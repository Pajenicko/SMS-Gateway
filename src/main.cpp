/**
 * SMS Gateway Pro
 *
 * Main program: setup and the loop task. Stages M1 (Ethernet, web
 * interface, login, settings, firmware upload with its own signing key,
 * diagnostics), M2 (the modem task: AT engine, PDU codec, reading the
 * modem storage, sending), M3 (the message store: StoreTask, archive,
 * outbox, state log; received messages stored, then deleted from the
 * modem), M4 (the REST API v1: keys, idempotency, cost protection) and
 * M5 (the webhook and e-mail notifications, Notify/NotifyTask.h).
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

#include <Arduino.h>
#include <esp_task_wdt.h>

#include "config.h"
#include "Data/Logging.h"
#include "Hardware/FlashPermit.h"
#include "Hardware/HeapGuard.h"
#include "Hardware/Liveness.h"
#include "Hardware/Peripherals.h"
#include "Hardware/PowerSource.h"
#include "Modem/ModemTask.h"
#include "Network/Uplink.h"
#include "Notify/NotifyTask.h"
#include "Notify/TlsClient.h"
#include "Security/SecureRandom.h"
#include "Security/VersionMarker.h"
#include "Storage/ConfigManager.h"
#include "Storage/FileSystem.h"
#include "Store/StoreTask.h"
#if defined(SMSGW_BENCH_TESTS)
#include "Storage/BenchFsTest.h"
#endif
#include "Hardware/HeapWatch.h"
#include "Update/GatewayOta.h"
#include "Web/ApiKeys.h"
#include "Web/LoopJobs.h"
#include "Web/WebServer.h"

// The LittleFS metadata bound set at mount (Network/DriverConfig.cpp)
extern "C" uint32_t lfsMetadataMax, lfsLookahead;

Logger logger;
ConfigManager *configManager = nullptr;
Uplink *uplink = nullptr;
WebPortal *webPortal = nullptr;
PowerSource *powerSource = nullptr;

// Restarts because the heap stayed fragmented, counted in RTC memory: kept
// across ESP.restart() and panics, cleared by a power cycle and after an
// hour with a healthy heap
static constexpr uint32_t FRAG_RESTART_MAGIC = 0x46524147; // "FRAG"
static constexpr uint32_t FRAG_RESTARTS_MAX = HeapWatch::MAX_RESTARTS;
RTC_NOINIT_ATTR static uint32_t fragRestartMagic;
RTC_NOINIT_ATTR static uint32_t heapFragRestarts;
// Where the loop task was (a step number; a task watchdog reset
// names the loop task but not where it stood) - logged after such a reset
RTC_NOINIT_ATTR uint32_t gwLoopStep;
// The longest gap between two loop passes since boot (ms; /diag/heap): the
// loop task's share of the CPU under load (a request flood)
uint32_t gwLoopMaxGapMs = 0;

// Loop task stack: settings saves (JSON on the heap), PBKDF2 of a new
// password, NVS and OTA activation. No TLS and no network client runs in
// the loop task (the webhook / e-mail have their own task, M5); check
// "stackFree" in /diag/heap
SET_LOOP_TASK_STACK_SIZE(8 * 1024);

// Rollback (Update/GatewayOta.h): the core leaves a new firmware in the
// bootloader's PENDING_VERIFY state; GatewayOta::process() marks it valid
// after 120 s of normal operation, a reset before that rolls back
extern "C" bool verifyRollbackLater()
{
    return true;
}

void setup()
{
    // The modem is powered off and its UART pins are inputs before anything else
    Peripherals::modemOff();
    // mbedTLS's guarded allocator before its first user (the random source's
    // DRBG, the firmware signature check, TLS): Notify/TlsClient.h
    TlsClient::installAllocator();
    Liveness::captureLastRestart();

    // Task watchdog: keep panic, do not watch the CPU0 idle task (the lwIP
    // thread can have CPU0 to itself under a LAN connection flood; a hung
    // lwIP thread is caught by Hardware/Liveness). Watched: the loop task
    // (added at the end of setup()) and the AsyncTCP task
    esp_task_wdt_config_t wdtConfig = {
        .timeout_ms = WDT_TIMEOUT * 1000,
        .idle_core_mask = 0,
        .trigger_panic = true,
    };
    if (esp_task_wdt_reconfigure(&wdtConfig) == ESP_ERR_INVALID_STATE)
    {
        esp_task_wdt_init(&wdtConfig);
    }

    Serial.begin(115200);
    delay(200);
    Serial.println("\n\nSMS Gateway - " BOARD_NAME);

    // Secrets generator: seeded from the bootloader entropy source, which must
    // run before any WiFi start (Security/SecureRandom.h)
    const bool rngOk = SecureRandom::begin();
    const uint32_t mountStart = millis();
    const bool fsOk = FileSystem::mount();
    const uint32_t mountMs = millis() - mountStart;
    if (!logger.init(LOG_RING_BYTES))
    {
        Serial.println("ERROR: logger initialization failed");
    }
    FlashPermit::setLogger(&logger);
    logger.info(String("SMS Gateway v") + VersionMarker::version() + " starting");
    if (fsOk)
    {
        logger.info("LittleFS mounted in " + String(mountMs) + " ms");
    }
    if (lfsMetadataMax)
    {
        logger.logf(LogLevel::INFO, "LittleFS metadata compaction bound %lu B, allocator window %lu B",
                    (unsigned long)lfsMetadataMax, (unsigned long)lfsLookahead);
    }
    else
    {
        logger.warning("LittleFS metadata bound NOT set (unexpected configuration) - file operations at full "
                       "storage can take ~0.5-1 s");
    }
    if (!rngOk)
    {
        logger.error("Secure random generator NOT seeded - no sessions, passwords or passphrases can be made");
    }
    if (!fsOk)
    {
        // Never formatted automatically (from M3 the partition holds the
        // messages): the admin decides in the web interface (System page; on
        // a fresh device the password page)
        logger.error("STORAGE NOT MOUNTED: LittleFS did not mount 3 times (" + String(mountMs) +
                     " ms) - running without storage, settings cannot be saved; restart once if the device held "
                     "data, else format it in the web interface (erases the partition)");
    }
    if (fragRestartMagic != FRAG_RESTART_MAGIC || esp_reset_reason() == ESP_RST_POWERON ||
        heapFragRestarts > FRAG_RESTARTS_MAX)
    {
        fragRestartMagic = FRAG_RESTART_MAGIC;
        heapFragRestarts = 0;
    }
    else if (heapFragRestarts > 0)
    {
        logger.warning("Restarted because the heap stayed fragmented (" + String(heapFragRestarts) + " in a row)");
    }
    Liveness::logLastRestart(logger);
    if (esp_reset_reason() != ESP_RST_POWERON && esp_reset_reason() != ESP_RST_SW)
    {
        logger.warning("Restart (reason " + String((int)esp_reset_reason()) + "): the loop task was at step " +
                       String((unsigned long)gwLoopStep));
    }
    gwLoopStep = 0;

    configManager = new ConfigManager(logger);
    configManager->begin();
    ApiKeys::begin(logger); // the REST API keys and cost settings (/api.bin)
    setenv("TZ", configManager->posixTimezone().c_str(), 1);
    tzset();

    GatewayOta::begin(logger);

    powerSource = new PowerSource(logger);
    powerSource->begin();

    Peripherals::loraSleep(logger);

    const HeapGuard::Heap before = HeapGuard::usable();
    logger.info("Before network start - 8-bit heap " + String((unsigned)before.free) + " B free");
    uplink = new Uplink(*configManager, logger);
    uplink->begin();
    Liveness::start(); // needs the lwIP thread (up after the network start)

    webPortal = new WebPortal(*configManager, logger);
    webPortal->begin();
    uplink->setCaptiveCallback([](bool on) { webPortal->setCaptive(on); });

    // The message store (rebuilt in its own task) and the modem task
    // (powers the modem on 20 s after boot when enabled): received records
    // go to the store, which acknowledges them for deletion
    // The webhook / e-mail task (M5): its settings first - the store needs
    // the channels' wishes when it opens
    const size_t beforeNotify = HeapGuard::usable().free;
    NotifyTask::begin(logger);
    logger.info("Notify task started - 8-bit heap " + String((unsigned)HeapGuard::usable().free) + " B free (" +
                String((int)(beforeNotify - HeapGuard::usable().free)) + " B for the task)");
    const size_t beforeStore = HeapGuard::usable().free;
    StoreTask::begin(logger);
    logger.info("Store task started - 8-bit heap " + String((unsigned)HeapGuard::usable().free) + " B free (" +
                String((int)(beforeStore - HeapGuard::usable().free)) + " B for the task)");
    Modem::setSink(StoreTask::sink());
    const size_t beforeModem = HeapGuard::usable().free;
    Modem::begin(*configManager, logger);
    logger.info("Modem task started - 8-bit heap " + String((unsigned)HeapGuard::usable().free) + " B free (" +
                String((int)(beforeModem - HeapGuard::usable().free)) + " B for the task)");

    esp_task_wdt_add(nullptr);
    TaskHandle_t asyncTask = xTaskGetHandle("async_tcp");
    if (asyncTask && esp_task_wdt_status(asyncTask) == ESP_ERR_NOT_FOUND)
    {
        esp_task_wdt_add(asyncTask);
    }
    const HeapGuard::Heap heap = HeapGuard::usable();
    logger.info("Started - 8-bit heap " + String((unsigned)heap.free) + " B free, largest block " +
                String((unsigned)heap.largest) + " B");
}

// Serial console (physical access): "reset-password" clears the web
// password, "reset-network" switches Ethernet back to DHCP and WiFi off
static void serialConsole()
{
    static char line[33];
    static size_t len = 0;
    while (Serial.available())
    {
        const char c = (char)Serial.read();
        if (c != '\n' && c != '\r')
        {
            if (len < sizeof(line) - 1)
            {
                line[len++] = c;
            }
            continue;
        }
        line[len] = '\0';
        len = 0;
        if (strcmp(line, "reset-password") == 0)
        {
            webPortal->resetAdminPassword();
        }
        else if (strcmp(line, "reset-network") == 0)
        {
            ConfigCodec::Settings s = configManager->settings();
            s.ethStatic = false;
            s.wifiEnabled = false;
            if (configManager->save(s) == nullptr)
            {
                logger.warning("Network reset from the serial console (DHCP, WiFi off) - restarting");
                // The web interface's deferred path: a new firmware waiting
                // for its validation is not rolled back by it
                webPortal->requestRestart("serial console", 200);
            }
            else
            {
                logger.error("Network reset from the serial console: saving failed");
            }
        }
    }
}

// Fragmentation restarts (Hardware/HeapWatch.h); the counter is in RTC memory
static void heapWatch()
{
    static HeapWatch watch;
    const size_t largest = HeapGuard::usable().largest;
    switch (watch.step(largest, millis(), heapFragRestarts))
    {
    case HeapWatch::Action::WentLow:
        logger.warning("Heap fragmented: largest free block " + String((unsigned)largest) + " B");
        break;
    case HeapWatch::Action::Restart:
        heapFragRestarts++;
        logger.error("Heap fragmented for 15 minutes - restarting");
        // Never validates a new firmware waiting for it (bad health): the
        // bootloader rolls such an image back
        GatewayOta::beforeRestart("heap watch");
        delay(200);
        ESP.restart();
        break;
    case HeapWatch::Action::GiveUp:
        logger.error("Heap fragmented for 15 minutes after " + String(HeapWatch::MAX_RESTARTS) +
                     " restarts in a row - not restarting again until it recovers for an hour");
        break;
    case HeapWatch::Action::Cleared:
        heapFragRestarts = 0;
        logger.info("Heap healthy for an hour - fragmentation restart counter cleared");
        break;
    default:
        break;
    }
}

void loop()
{
    static uint32_t lastPass = 0;
    const uint32_t passAt = millis();
    if (lastPass && passAt - lastPass > gwLoopMaxGapMs)
    {
        gwLoopMaxGapMs = passAt - lastPass;
    }
    lastPass = passAt;
    esp_task_wdt_reset();
    gwLoopStep = 1;
    uplink->process();
    gwLoopStep = 2;
    powerSource->process();
    gwLoopStep = 3;
    webPortal->handleClient(); // 30.. = ApiServer::pump
    gwLoopStep = 4;
    LoopJobs::process();
    gwLoopStep = 5;
    ApiKeys::process(); // last_used to flash at most hourly
    gwLoopStep = 6;
#if defined(SMSGW_BENCH_TESTS)
    BenchFsTest::process();
#endif
    // A new firmware is validated after 120 s with the web server up and the
    // lwIP thread healthy
    const Liveness::Status live = Liveness::status();
    GatewayOta::process(webPortal->started(), live.tcpipAgeMs < Liveness::TCPIP_HANG_MS);
    gwLoopStep = 7;
    heapWatch();
    serialConsole();
    gwLoopStep = 8;

    static uint32_t lastFsSample = 0;
    if (millis() - lastFsSample > 60000)
    {
        lastFsSample = millis();
        gwLoopStep = 9;
        FileSystem::refresh(); // the pages show the sample (never read in the AsyncTCP task)
    }

    static uint32_t lastMemLog = 0;
    if (millis() - lastMemLog > 600000)
    {
        lastMemLog = millis();
        const HeapGuard::Heap heap = HeapGuard::usable();
        logger.info("Memory - 8-bit heap: free " + String((unsigned)heap.free) + " B, largest block " +
                    String((unsigned)heap.largest) + " B, low " +
                    String((unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT)) + " B");
    }
    gwLoopStep = 10;
    delay(5);
}
