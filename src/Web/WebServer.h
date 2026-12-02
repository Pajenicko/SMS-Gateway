/**
 * SMS Gateway Pro
 *
 * WebPortal - the admin web interface (login, Status, Network, API keys
 * and cost protection, System, Firmware, Logs), /diag/heap, /diag/modem,
 * /diag/store; the REST API under /api/ is Web/ApiServer.h. Bench builds
 * add /diag/bench/... (synthetic received records, store fault injection
 * and actions, modem fault hooks).
 *
 * - Every path but the login page, the shared assets and /api/ needs a
 *   login session (Web/WebAuth.h); without a password set the admin must
 *   choose one first. /api/ has its own tokens and refuses every client
 *   on the setup access point (isSoftApClient(); design 6.1).
 * - Handlers run in the AsyncTCP task and never write flash: saves go to
 *   the loop task (Web/LoopJobs.h).
 * - Pages are admitted against the 8-bit heap (HeapGuard::admit, at most
 *   WEB_HEAVY_RESPONSES_MAX at once); the request limits of the patched
 *   libraries (scripts/patch_asyncwebserver.py) apply before any handler.
 * - Firmware upload: streamed into the OTA slot from the AsyncTCP task with
 *   the gateway in quiesce mode (Hardware/FlashPermit.h); the image is
 *   checked and activated by the loop task (Update/GatewayOta.h).
 *
 * Structure taken over from the expLORA gateway firmware.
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
#include <AsyncTCP.h>
#include <ESPAsyncWebServer.h>
#include <atomic>
#include <memory>

#include "../Data/Logging.h"
#include "../Storage/ConfigManager.h"
#include "../Update/GatewayOta.h"
#include "LoopJobs.h"
#include "WebAuth.h"

// The request came in over the setup access point (its local address is
// the AP's). Used to refuse the REST API there
bool isSoftApClient(AsyncWebServerRequest *request);

class WebPortal
{
public:
    WebPortal(ConfigManager &config, Logger &log);

    void begin();

    // loop(): deferred restart
    void handleClient();

    // Captive portal DNS on / off (Uplink callback, loop task)
    void setCaptive(bool on);

    bool started() const { return serverStarted; }

    // Serial console recovery (loop task)
    void resetAdminPassword() { auth.resetPassword(); }
    // A restart from elsewhere (the serial console): the same deferred path
    // as the web interface's (it waits for a new firmware's validation)
    void requestRestart(const char *why, uint32_t delayMs) { scheduleRestart(delayMs, why); }

private:
    AsyncWebServer server;
    ConfigManager &config;
    Logger &logger;
    WebAuth auth;
    bool serverStarted = false;
    std::atomic<bool> captive{false};

    // Deferred restart: handlers / jobs ask for it, handleClient() restarts
    // once the response had time to go out
    // (the first request counts: Update/GatewayImage.h RestartRequest)
    GatewayImage::RestartRequest restart;
    bool restartWaitLogged = false;
    void scheduleRestart(uint32_t delayMs = 1500, const char *why = "web interface");
    // While a new firmware waits for its validation: what the restart does
    // (waits, at most until the cap / rolls back), else ""
    String restartNote();
    // Seconds a result page waits before it reloads: the restart's wait
    // (when it waits) plus 15 s
    uint32_t restartRefreshS();

    // Firmware upload (AsyncTCP task until it is handed to a job)
    std::shared_ptr<GatewayOta::Writer> otaWriter;
    AsyncWebServerRequest *otaOwner = nullptr;
    bool otaSawFile = false;
    bool otaFileDone = false;
    String otaError;
    uint64_t otaSession = 0;
    uint32_t otaQuiesce = 0; // token of the upload's quiesce period
    void abortUpload(const String &reason);

    using Handler = void (WebPortal::*)(AsyncWebServerRequest *);
    void route(const char *uri, WebRequestMethodComposite method, Handler handler);
    void setupRoutes();
    void requireLogin(AsyncWebServerRequest *request, ArMiddlewareNext next);
    bool formAllowed(AsyncWebServerRequest *request);
    std::atomic<uint32_t> formRefused{0}; // POSTs refused for the form token / origin (/diag/heap)
    std::atomic<uint32_t> oomRefused{0};  // handlers that ran out of memory (bad_alloc -> 503)

    // An HTML page with the session's form token filled in (Web/WebForms.h)
    void page(AsyncWebServerRequest *request, int code, String html, const char *retryAfter = nullptr);
    // A refused form (400): the reason and a way back
    void formError(AsyncWebServerRequest *request, const char *title, const String &message, const char *back);

    // Answers with the job's result page once the loop task ran it (503 at
    // once when the job queue is full)
    void sendJob(AsyncWebServerRequest *request, const std::shared_ptr<LoopJob> &job,
                 const String &setCookie = String());

    void handleLogin(AsyncWebServerRequest *request);
    void handleLoginPost(AsyncWebServerRequest *request);
    void handleLogout(AsyncWebServerRequest *request);
    void handleLogoutPage(AsyncWebServerRequest *request);
    void handlePassword(AsyncWebServerRequest *request);
    String storageNotice();
    void handlePasswordPost(AsyncWebServerRequest *request);
    void handleStatus(AsyncWebServerRequest *request);
    void handleNetwork(AsyncWebServerRequest *request);
    void handleNetworkPost(AsyncWebServerRequest *request);
    void handleSystem(AsyncWebServerRequest *request);
    void handleTimezonePost(AsyncWebServerRequest *request);
    void handleRestartPost(AsyncWebServerRequest *request);
    void handleRecoveryPost(AsyncWebServerRequest *request);
    void handlePassphrasePost(AsyncWebServerRequest *request);
    void handleFormatPost(AsyncWebServerRequest *request);
    void handleLogs(AsyncWebServerRequest *request);
    void handleLogsClear(AsyncWebServerRequest *request);
    void handleFirmware(AsyncWebServerRequest *request);
    void handleSignedOnlyPost(AsyncWebServerRequest *request);
    void handleConfirmPost(AsyncWebServerRequest *request);
    void handleUploadComplete(AsyncWebServerRequest *request);
    void handleUploadChunk(AsyncWebServerRequest *request, const String &filename, size_t index, uint8_t *data,
                           size_t len, bool final);
    void handleKeys(AsyncWebServerRequest *request);
    void handleKeysCreate(AsyncWebServerRequest *request);
    void handleKeysRevoke(AsyncWebServerRequest *request);
    void handleKeysLimits(AsyncWebServerRequest *request);
    void handleCost(AsyncWebServerRequest *request);
    void handleCostPost(AsyncWebServerRequest *request);
    // Messages (Store/StoreHtml.h through StoreTask read jobs) and the
    // admin's writes on them (StoreTask write jobs, as the API's)
    void handleMsgIn(AsyncWebServerRequest *request);
    void handleMsgInOne(AsyncWebServerRequest *request);
    void handleMsgOut(AsyncWebServerRequest *request);
    void handleMsgOutOne(AsyncWebServerRequest *request);
    void handleMsgAck(AsyncWebServerRequest *request);
    void handleMsgCancel(AsyncWebServerRequest *request);
    void handleSend(AsyncWebServerRequest *request);
    void handleSendPost(AsyncWebServerRequest *request);
    void handleStatusClear(AsyncWebServerRequest *request);
    void handleNotify(AsyncWebServerRequest *request);
    void handleNotifyWebhook(AsyncWebServerRequest *request);
    void handleNotifySmtp(AsyncWebServerRequest *request);
    void handleNotifySecret(AsyncWebServerRequest *request);
    void handleNotifyTest(AsyncWebServerRequest *request);
    void handleNotifyCa(AsyncWebServerRequest *request);
    void handleDiagHeap(AsyncWebServerRequest *request);
    void handleDiagModem(AsyncWebServerRequest *request);
    void handleDiagStore(AsyncWebServerRequest *request);
#if defined(SMSGW_BENCH_TESTS)
    void handleBenchInject(AsyncWebServerRequest *request);
    void handleBenchStore(AsyncWebServerRequest *request);
    void handleBenchModem(AsyncWebServerRequest *request);
#endif
    void handleNotFound(AsyncWebServerRequest *request);
};

extern WebPortal *webPortal;
