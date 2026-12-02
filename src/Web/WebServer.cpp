/**
 * SMS Gateway Pro
 *
 * WebPortal - see WebServer.h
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

#include "WebServer.h"

#include <esp_heap_caps.h>
#include <esp_system.h>
#include <mutex>
#include <new>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#include "../Data/TimeZones.h"
#include "../Hardware/FlashPermit.h"
#include "../Hardware/HeapGuard.h"
#include "../Hardware/Liveness.h"
#include "../Hardware/Peripherals.h"
#include "../Hardware/PowerSource.h"
#include "../Modem/AtParse.h"
#include "../Modem/ModemTask.h"
#include "../Store/StoreTask.h"
#if defined(SMSGW_BENCH_TESTS)
#include "../Sms/PduSubmit.h"
#include "../Store/StoreRender.h"
#include "../Store/SyntheticPdu.h"
// Fake messages of the fault tests (never handed to the modem: sending is
// held; an unallocated number in case they ever were)
static const char *const FAKE_NUMBER = "+999000000001";
#endif
#include "../Network/CaptiveDns.h"
#include "../Security/SecureRandom.h"
#include "../Network/Uplink.h"
#include "../Storage/FileSystem.h"
#if defined(SMSGW_BENCH_TESTS)
#include "../Storage/BenchFsTest.h"
#include <Preferences.h>
#endif
#include "../config.h"
#include "ApiKeys.h"
#include "ApiServer.h"
#include "../Notify/NotifyTask.h"
#include "../Notify/TlsClient.h"
#include "HtmlEscape.h"
#include "Pages.h"
#include "WebAssets.h"
#include "RateGate.h"
#include "WebForms.h"
#include "../Api/Cursor.h"
#include "../Store/StoreHtml.h"

// Request attribute set on a request the patched parser must drop. The
// library keys attributes by pointer, so both sides use this one symbol
// (declared extern in scripts/patch_asyncwebserver.py)
extern const char GW_REJECT_ATTR[] = "gw_reject";
// A logged-in Send form of 4-8 kB: every limit of a form still applies in
// the patched parser (heap gate, receive deadline, 30 s lifetime)
extern const char GW_BOUNDED_ATTR[] = "gw_bounded";
// Answered 503 at the headers (the heap is short for a 4-8 kB Send body)
static const char GW_BUSY_ATTR[] = "gw_busy";
extern uint32_t gwLoopMaxGapMs; // src/main.cpp

// Counted by the patched libraries (scripts/patch_asyncwebserver.py), shown
// in /diag/heap: connections reset at accept, deliveries of incoming data
// lwIP had to keep because the heap was short, requests dropped while being
// received (heap, deadline, size), events kept behind the full AsyncTCP
// queue, the longest such list, events lost
std::atomic<uint32_t> gwAcceptRefused{0};
std::atomic<uint32_t> gwRecvDeferred{0};
std::atomic<uint32_t> gwQueueOverflow{0};
std::atomic<uint32_t> gwQueueOverflowHigh{0};
std::atomic<uint32_t> gwEventLost{0};
std::atomic<uint32_t> gwReceiveDropped{0};
// The async task's sleeps after a burst of work (patch)
std::atomic<uint32_t> gwAsyncYields{0};

// New connections over the rate are reset at accept (src/Web/RateGate.h).
// Called in the lwIP thread only (the one writer of the gate)
static RateGate acceptGate;
bool gwAcceptAllowed(uint32_t ip)
{
    return acceptGate.allow(ip, millis());
}

// Requests whose body would be parsed into RAM are limited (the body is read
// before the login middleware runs); firmware uploads are streamed instead.
// Must match MAX_FORM_BODY in scripts/patch_asyncwebserver.py
static constexpr size_t MAX_REQUEST_BODY = 4096;
// The Send test SMS form of a logged-in session (OversizeRequestHandler):
// the patched parser treats a body above 4 kB that got this far like an
// upload (exempt from its heap gate); handleSendPost admits it afterwards
static constexpr size_t SEND_FORM_BODY = 8192;

// Receive timeout of a logged-in upload (the library sets 3 s): longer than
// a heap shortage lasts under load; a longer silence closes the connection
static constexpr uint32_t UPLOAD_RX_TIMEOUT_S = 30;
// Quiesce mode ends by itself this long after the last upload chunk
static constexpr uint32_t UPLOAD_IDLE_MS = 60000;

bool isSoftApClient(AsyncWebServerRequest *request)
{
    if (!request->client())
    {
        return false;
    }
    // From the access point's /24 (config.h: an unusual subnet, so a LAN
    // client never matches), or arrived on the AP's own address
    const IPAddress remote = request->client()->remoteIP();
    if (remote[0] == AP_IP_A && remote[1] == AP_IP_B && remote[2] == AP_IP_C)
    {
        return true;
    }
    const IPAddress ap = uplink ? uplink->getApIP() : IPAddress();
    return ap != IPAddress() && request->client()->localIP() == ap;
}

class OversizeRequestHandler : public AsyncWebHandler
{
public:
    explicit OversizeRequestHandler(WebAuth &webAuth) : auth(webAuth) {}

    // Only a logged-in multipart firmware upload may be large: any other
    // body would be buffered in RAM. Headers, including the session cookie,
    // are parsed at this point. /api/ is the API handler's (it answers 413
    // in its own envelope, Web/ApiServer.h)
    bool canHandle(AsyncWebServerRequest *request) const override
    {
        if (request->contentLength() <= MAX_REQUEST_BODY || request->url().startsWith("/api/"))
        {
            return false;
        }
        const bool upload = request->method() == HTTP_POST && request->url() == "/firmware" &&
                            request->contentType().startsWith("multipart/form-data");
        // Send test SMS: the longest text the API takes (10
        // parts: 670 UCS-2 characters, 1,530 GSM-7 septets) is up to ~4.6 kB
        // once the browser URL-encodes it (%XX per byte), above the 4 kB of
        // every other form: up to SEND_FORM_BODY for a logged-in session
        // The CA upload (Notifications) has the same bound: 4 kB of PEM
        // URL-encoded (%2B, %2F, %0D%0A ...) is up to ~5 kB
        const bool send = request->method() == HTTP_POST &&
                          (request->url() == "/send" || request->url() == "/notify/ca") &&
                          request->contentLength() <= SEND_FORM_BODY &&
                          request->contentType().startsWith("application/x-www-form-urlencoded");
        if (send && auth.hasPassword() && auth.isAuthorized(request))
        {
            // The library keeps the body (and its parameters) in RAM before
            // handleSendPost admits it: refused at the headers when the heap
            // could not hold it twice next to the reserve
            const HeapGuard::Heap h = HeapGuard::usable();
            const size_t len = request->contentLength();
            if (h.free < 2 * len + HeapGuard::BASE_RESERVE + HeapGuard::ACTIVE_GROWTH || h.largest < len + 64)
            {
                request->setAttribute(GW_REJECT_ATTR, true);
                request->setAttribute(GW_BUSY_ATTR, true);
                return true;
            }
            request->setAttribute(GW_BOUNDED_ATTR, true);
            return false;
        }
        if (upload && auth.hasPassword() && auth.isAuthorized(request))
        {
            // The patched AsyncTCP defers incoming data while the 8-bit heap
            // is short; deferred data does not refresh the rx timestamp
            request->client()->setRxTimeout(UPLOAD_RX_TIMEOUT_S);
            return false;
        }
        // The library would still receive the whole body: the patched
        // parser drops a marked request at its next data
        request->setAttribute(GW_REJECT_ATTR, true);
        return true;
    }
    void handleRequest(AsyncWebServerRequest *request) override
    {
        if (request->hasAttribute(GW_BUSY_ATTR))
        {
            AsyncWebServerResponse *r = request->beginResponse(503, "text/plain", "Low memory, try again");
            r->addHeader("Retry-After", "1");
            request->send(r);
            return;
        }
        request->send(413, "text/plain", "Request too large");
    }

private:
    WebAuth &auth;
};

// --- heavy responses ---------------------------------------------------------------------

// Pages running now and the refusals. Only the AsyncTCP task touches them
// (handlers and the disconnect callback). A slot is freed by the request's
// onDisconnect - or after HEAVY_SLOT_EXPIRY_MS: every request is closed
// after 30 s (patch MAX_REQUEST_LIFETIME_MS), so an older slot belongs to a
// request whose disconnect never came
static constexpr uint32_t HEAVY_SLOT_EXPIRY_MS = 45000;
struct HeavySlot
{
    AsyncWebServerRequest *request;
    uint32_t since;
};
static HeavySlot heavySlots[WEB_HEAVY_RESPONSES_MAX];
static std::atomic<unsigned> heavyActive{0};
static std::atomic<uint32_t> heavyRefusedBusy{0};
static std::atomic<uint32_t> heavyRefusedLow{0};
static std::atomic<uint32_t> heavyExpired{0};

static void heavyExpire()
{
    unsigned active = 0;
    for (auto &slot : heavySlots)
    {
        if (slot.request && millis() - slot.since >= HEAVY_SLOT_EXPIRY_MS)
        {
            slot.request = nullptr;
            heavyExpired++;
            HeapGuard::streamingEnd();
        }
        active += slot.request != nullptr;
    }
    heavyActive = active;
}

// A page is refused with 503 while WEB_HEAVY_RESPONSES_MAX of them run or
// the usable (8-bit) heap is short (HeapGuard::admit). An admitted request
// holds its slot until its connection closes (request->onDisconnect, so a
// handler that calls this never sets its own onDisconnect)
// peak = the response's own peak when it is not a String page (0 =
// HeapGuard::stringPagePeak(pageSize)); pageSize is then its largest block
static bool rejectLowMemory(AsyncWebServerRequest *request, size_t pageSize, size_t peak = 0, bool countTls = true)
{
    heavyExpire();
    // The web's own pages count through `active`; the API's pages going out
    // now (HeapGuard::streaming) on top
    const unsigned active = heavyActive.load();
    const HeapGuard::Admit admit = HeapGuard::admit(
        HeapGuard::usable(), (peak ? peak : HeapGuard::stringPagePeak(pageSize)) + HeapGuard::streamingGrowth(active),
        pageSize, active, WEB_HEAVY_RESPONSES_MAX, countTls);
    if (admit == HeapGuard::Admit::Busy)
    {
        heavyRefusedBusy++;
        AsyncWebServerResponse *r = request->beginResponse(503, "text/plain", "Busy, try again");
        r->addHeader("Retry-After", "1"); // a client that honours it does not retry at once
        request->send(r);
        return true;
    }
    if (admit == HeapGuard::Admit::LowMemory)
    {
        heavyRefusedLow++;
        AsyncWebServerResponse *r = request->beginResponse(503, "text/plain", "Low memory, try again");
        r->addHeader("Retry-After", "1"); // a client that honours it does not retry at once
        request->send(r);
        return true;
    }
    for (auto &slot : heavySlots)
    {
        if (!slot.request)
        {
            slot.request = request;
            slot.since = millis();
            break;
        }
    }
    heavyActive++;
    HeapGuard::streaming()++;
    request->onDisconnect([request]() {
        for (auto &slot : heavySlots)
        {
            if (slot.request == request)
            {
                slot.request = nullptr;
                heavyActive--;
                HeapGuard::streamingEnd();
                break;
            }
        }
    });
    return false;
}

// Every HTML page: never framed, scripts / styles / forms of this origin
// only (the pages use /a.css and /a.js, nothing inline), never cached
static void htmlHeaders(AsyncWebServerResponse *r)
{
    r->addHeader("Cache-Control", "no-store");
    r->addHeader("X-Frame-Options", "DENY");
    r->addHeader("X-Content-Type-Options", "nosniff");
    // The upload's form token is in its URL: never sent on
    // as a Referer; a.js also takes it out of the address bar
    r->addHeader("Referrer-Policy", "no-referrer");
    r->addHeader("Content-Security-Policy",
                 "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
}

// A chunked response whose body callback may answer RESPONSE_TRY_AGAIN must
// send one byte first, at its very first call: ESPAsyncWebServer
// 3.7.4 moves to RESPONSE_CONTENT before it asks the callback, and a TRY_AGAIN
// there keeps the head for the next call without taking its length off the
// socket space - a large first chunk then overruns the socket's space by the
// head's length and the end of the chunk is lost (the M3 finding). One byte
// (a newline before the page: whitespace, ignored by HTML) gets the head out
// with it; every later chunk is sized by the library correctly. Returns true
// when it wrote the byte (the callback returns 1)
static bool firstByte(bool &started, uint8_t *buffer, size_t maxLen)
{
    if (started || maxLen == 0)
    {
        return false;
    }
    started = true;
    buffer[0] = '\n';
    return true;
}

// A password that could not be checked (low memory): the client may retry soon
static const char *const LOW_MEMORY_RETRY_S = "5";

static void sendHtml(AsyncWebServerRequest *request, int code, const String &html, const char *retryAfter = nullptr)
{
    AsyncWebServerResponse *r = request->beginResponse(code, "text/html", html);
    htmlHeaders(r);
    if (retryAfter)
    {
        r->addHeader("Retry-After", retryAfter);
    }
    request->send(r);
}

static String param(AsyncWebServerRequest *request, const char *name)
{
    const AsyncWebParameter *p = request->getParam(name, true);
    return p ? p->value() : String();
}

#if defined(SMSGW_BENCH_TESTS)
static uint32_t paramU32(AsyncWebServerRequest *request, const char *name, uint32_t def, bool post);
#endif

static_assert(Store::FORM_MARK == WebForms::FIELD_MARK, "one mark for the form token field");

// The form token into a page built as a String (Web/WebForms.h): the
// replacement grows the page by ~70 B per form
static void fillMarks(String &html, const String &token)
{
    if (html.indexOf(WebForms::FIELD_MARK) >= 0)
    {
        html.replace(String(WebForms::FIELD_MARK), "<input type=hidden name=ft value=" + token + ">");
    }
    if (html.indexOf(WebForms::TOKEN_MARK) >= 0)
    {
        html.replace(String(WebForms::TOKEN_MARK), token);
    }
}

void WebPortal::page(AsyncWebServerRequest *request, int code, String html, const char *retryAfter)
{
    fillMarks(html, auth.formToken(request));
    sendHtml(request, code, html, retryAfter);
}

void WebPortal::formError(AsyncWebServerRequest *request, const char *title, const String &message, const char *back)
{
    page(request, 400, Pages::notice(title, message, back, 0));
}

// --- portal ------------------------------------------------------------------------------

WebPortal::WebPortal(ConfigManager &cfg, Logger &log) : server(HTTP_PORT), config(cfg), logger(log), auth(cfg, log)
{
}

#if defined(SMSGW_BENCH_TESTS)
// M7 soak (bench only): a boot counter in NVS, so a monitor polling every
// 30 s sees every restart, even two within one poll. One NVS write per boot
static uint32_t benchBoots = 0;

static void benchCountBoot()
{
    Preferences p;
    if (!p.begin("smsm7", false))
    {
        return;
    }
    FlashWriteGuard guard;
    benchBoots = p.getUInt("boots", 0) + 1;
    p.putUInt("boots", benchBoots);
    p.end();
}
#endif

void WebPortal::begin()
{
#if defined(SMSGW_BENCH_TESTS)
    benchCountBoot();
#endif
    setupRoutes();
    server.begin();
    serverStarted = true;
    logger.info("Web server started on port " + String(HTTP_PORT));
}

void WebPortal::scheduleRestart(uint32_t delayMs, const char *why)
{
    // A further request while one waits keeps the first one's time (the
    // wait's cap counts from it) and reason
    restart.request(millis(), delayMs, why);
}

String WebPortal::restartNote()
{
    uint32_t left = 0;
    bool failed = false;
    if (!GatewayOta::validationPending(&left, &failed))
    {
        return String();
    }
    if (failed)
    {
        return " Marking the new firmware valid failed: this restart rolls back to the previous firmware.";
    }
    const uint32_t capS = GatewayImage::RESTART_WAIT_MAX_MS / 1000;
    return String(" It waits for the validation of the new firmware first (") +
           (left ? "about " + String((unsigned long)left) + " s" : String("marking it valid is being retried")) +
           ", at most " + String((unsigned long)capS) +
           " s after the first restart request; a firmware not validated by then is rolled back by this restart).";
}

uint32_t WebPortal::restartRefreshS()
{
    uint32_t left = 0;
    bool failed = false;
    if (!GatewayOta::validationPending(&left, &failed) || failed)
    {
        return 15;
    }
    const uint32_t capS = GatewayImage::RESTART_WAIT_MAX_MS / 1000;
    const uint32_t wait = left ? left : capS;
    return (wait < capS ? wait : capS) + 15;
}

#if defined(SMSGW_BENCH_TESTS)
// Bench: memory held on purpose (action=hog) to test the low-heap paths
static constexpr size_t HOG_BLOCKS = 24;
static void *benchHog[HOG_BLOCKS] = {};
static uint32_t benchHogUntil = 0;
static std::atomic<bool> benchHogSet{false};
#endif

void WebPortal::handleClient()
{
    ApiServer::pump();
#if defined(SMSGW_BENCH_TESTS)
    if (benchHogSet && (int32_t)(millis() - benchHogUntil) >= 0)
    {
        for (auto &b : benchHog)
        {
            free(b);
            b = nullptr;
        }
        benchHogSet = false;
        logger.warning("BENCH: held memory freed");
    }
#endif
    uint32_t waited = 0;
    if (restart.due(millis(), waited)) // the requested time read once
    {
        // A new firmware still waiting for its validation: the restart
        // waits for it (a restart never validates; Update/GatewayImage.h)
        const char *restartWhy = restart.why();
        const GatewayImage::RestartGate gate = GatewayOta::restartGate(waited);
        if (gate == GatewayImage::RestartGate::Wait)
        {
            if (!restartWaitLogged)
            {
                restartWaitLogged = true;
                uint32_t left = 0;
                GatewayOta::validationPending(&left);
                logger.info(String("Restart (") + restartWhy + ") waits for the new firmware's validation (about " +
                            String((unsigned long)left) + " s, at most " +
                            String((unsigned long)(GatewayImage::RESTART_WAIT_MAX_MS / 1000)) +
                            " s from the request)");
            }
            return;
        }
        logger.info(String("Restarting (requested in the ") + restartWhy + ") - loop stack " +
                    String((unsigned)uxTaskGetStackHighWaterMark(nullptr)) + " B never used, async_tcp " +
                    String((unsigned)uxTaskGetStackHighWaterMark(xTaskGetHandle("async_tcp"))) + " B");
        GatewayOta::beforeRestart(restartWhy);
        delay(100);
        ESP.restart();
    }
}

void WebPortal::setCaptive(bool on)
{
    if (on == captive)
    {
        return;
    }
    if (on)
    {
        const IPAddress ip = uplink->getApIP();
        const uint32_t host = (uint32_t)ip[0] << 24 | (uint32_t)ip[1] << 16 | (uint32_t)ip[2] << 8 | ip[3];
        if (ip == IPAddress() || !CaptiveDns::start(host))
        {
            logger.warning("Captive portal DNS not started");
            return;
        }
        captive = true;
    }
    else
    {
        captive = false;
        CaptiveDns::stop();
    }
}

void WebPortal::route(const char *uri, WebRequestMethodComposite method, Handler handler)
{
    // An allocation that fails in a handler (std::bad_alloc: the framework
    // has C++ exceptions on) answers 503 instead of aborting the gateway
    // - the admissions above keep this rare
    server.on(uri, method, [this, handler](AsyncWebServerRequest *request) {
        try
        {
            (this->*handler)(request);
        }
        catch (const std::bad_alloc &)
        {
            // Best effort: at a total exhaustion the exception object itself
            // cannot be made (no emergency pool) and the gateway still
            // aborts; this catches the large allocations that fail first.
            // A response the handler already attached is replaced (the
            // library deletes it; its state - a job slot - is released by
            // its destructor); one already on the wire is left alone
            oomRefused++;
            if (!request->isSent())
            {
                try
                {
                    request->send(503, "text/plain", "Low memory, try again");
                }
                catch (const std::bad_alloc &)
                {
                    request->abort();
                }
            }
        }
    });
}

static void sendAsset(AsyncWebServerRequest *request, const char *type, const char *data, size_t len)
{
    AsyncWebServerResponse *r = request->beginResponse(200, type, (const uint8_t *)data, len);
    r->addHeader("Cache-Control", "public, max-age=31536000, immutable");
    request->send(r);
}

void WebPortal::setupRoutes()
{
    // First handler: claims oversized requests so their body is not parsed;
    // then the REST API (all of /api/, its own auth, no login middleware)
    server.addHandler(new OversizeRequestHandler(auth));
    ApiServer::begin(server, logger);
    server.addMiddleware([this](AsyncWebServerRequest *request, ArMiddlewareNext next) { requireLogin(request, next); });

    route("/login", HTTP_GET, &WebPortal::handleLogin);
    route("/login", HTTP_POST, &WebPortal::handleLoginPost);
    route("/logout", HTTP_GET, &WebPortal::handleLogoutPage);
    route("/logout", HTTP_POST, &WebPortal::handleLogout);
    route("/password", HTTP_GET, &WebPortal::handlePassword);
    route("/password", HTTP_POST, &WebPortal::handlePasswordPost);
    server.on("/a.css", HTTP_GET, [](AsyncWebServerRequest *request) {
        sendAsset(request, "text/css", WebAssets::CSS, sizeof(WebAssets::CSS) - 1);
    });
    server.on("/a.js", HTTP_GET, [](AsyncWebServerRequest *request) {
        sendAsset(request, "text/javascript", WebAssets::JS, sizeof(WebAssets::JS) - 1);
    });
    route("/network", HTTP_GET, &WebPortal::handleNetwork);
    route("/network", HTTP_POST, &WebPortal::handleNetworkPost);
    route("/keys/create", HTTP_POST, &WebPortal::handleKeysCreate);
    route("/keys/revoke", HTTP_POST, &WebPortal::handleKeysRevoke);
    route("/keys/limits", HTTP_POST, &WebPortal::handleKeysLimits);
    route("/keys", HTTP_GET, &WebPortal::handleKeys);
    route("/cost", HTTP_GET, &WebPortal::handleCost);
    route("/cost", HTTP_POST, &WebPortal::handleCostPost);
    route("/msg/in", HTTP_GET, &WebPortal::handleMsgIn);
    route("/msg/i", HTTP_GET, &WebPortal::handleMsgInOne);
    route("/msg/out", HTTP_GET, &WebPortal::handleMsgOut);
    route("/msg/o", HTTP_GET, &WebPortal::handleMsgOutOne);
    route("/msg/ack", HTTP_POST, &WebPortal::handleMsgAck);
    route("/msg/cancel", HTTP_POST, &WebPortal::handleMsgCancel);
    server.on("/msg", HTTP_GET, [](AsyncWebServerRequest *request) { request->redirect("/msg/in"); });
    route("/send", HTTP_GET, &WebPortal::handleSend);
    route("/send", HTTP_POST, &WebPortal::handleSendPost);
    route("/status/clear", HTTP_POST, &WebPortal::handleStatusClear);
    route("/notify/webhook", HTTP_POST, &WebPortal::handleNotifyWebhook);
    route("/notify/smtp", HTTP_POST, &WebPortal::handleNotifySmtp);
    route("/notify/secret", HTTP_POST, &WebPortal::handleNotifySecret);
    route("/notify/test", HTTP_POST, &WebPortal::handleNotifyTest);
    route("/notify/ca", HTTP_POST, &WebPortal::handleNotifyCa);
    route("/notify", HTTP_GET, &WebPortal::handleNotify);
    route("/system/timezone", HTTP_POST, &WebPortal::handleTimezonePost);
    route("/system/restart", HTTP_POST, &WebPortal::handleRestartPost);
    route("/system/recovery/passphrase", HTTP_POST, &WebPortal::handlePassphrasePost);
    route("/system/recovery", HTTP_POST, &WebPortal::handleRecoveryPost);
    route("/system/format", HTTP_POST, &WebPortal::handleFormatPost);
    route("/system", HTTP_GET, &WebPortal::handleSystem);
    route("/logs/clear", HTTP_POST, &WebPortal::handleLogsClear);
    route("/logs", HTTP_GET, &WebPortal::handleLogs);
    route("/diag/heap", HTTP_GET, &WebPortal::handleDiagHeap);
    route("/diag/modem", HTTP_GET, &WebPortal::handleDiagModem);
    route("/diag/store", HTTP_GET, &WebPortal::handleDiagStore);
#if defined(SMSGW_BENCH_TESTS)
    // Bench builds only: the LittleFS write cost test (Storage/BenchFsTest.h)
    server.on("/diag/fstest", HTTP_GET, [](AsyncWebServerRequest *request) {
        AsyncResponseStream *res = request->beginResponseStream("application/json");
        BenchFsTest::printJson(*res);
        request->send(res);
    });
    server.on("/diag/fstest", HTTP_POST, [](AsyncWebServerRequest *request) {
        request->send(BenchFsTest::start() ? 202 : 409, "text/plain", "");
    });
    // Bench builds only: synthetic received records, store fault injection
    // and actions, the modem fault hooks (reads and sends: the REST API)
    route("/diag/bench/inject", HTTP_POST, &WebPortal::handleBenchInject);
    route("/diag/bench/store", HTTP_POST, &WebPortal::handleBenchStore);
    route("/diag/bench/modem", HTTP_POST, &WebPortal::handleBenchModem);
    server.on("/diag/bench/eth", HTTP_POST, [](AsyncWebServerRequest *request) {
        // M7: a PHY reset now (inject = 1: the first driver start fails, 2: both)
        const AsyncWebParameter *p = request->getParam("inject", true);
        uplink->benchResetEthernet(p ? (uint8_t)p->value().toInt() : 0);
        request->send(202, "text/plain", "");
    });
    server.on("/diag/bench/floor", HTTP_POST, [](AsyncWebServerRequest *request) {
        const AsyncWebParameter *b = request->getParam("bytes", true);
        const uint32_t v = b ? (uint32_t)b->value().toInt() : 0;
        const AsyncWebParameter *o = request->getParam("other", true);
        const uint32_t w = o ? (uint32_t)o->value().toInt() : 0;
        HeapGuard::mbedtlsSessionFloor() =
            v >= HeapGuard::MBEDTLS_FLOOR_SESSION ? v : (uint32_t)HeapGuard::MBEDTLS_FLOOR_SESSION;
        HeapGuard::mbedtlsOtherFloor() = w >= HeapGuard::MBEDTLS_FLOOR ? w : (uint32_t)HeapGuard::MBEDTLS_FLOOR;
        request->send(200, "text/plain",
                      String((unsigned)HeapGuard::mbedtlsSessionFloor().load()) + " " +
                          String((unsigned)HeapGuard::mbedtlsOtherFloor().load()));
    });
    server.on("/diag/bench/statustls", HTTP_POST, [](AsyncWebServerRequest *request) {
        const AsyncWebParameter *on = request->getParam("exempt", true);
        HeapGuard::statusTlsExempt() = on && on->value() == "1";
        request->send(200, "text/plain", HeapGuard::statusTlsExempt() ? "exempt" : "reserved");
    });
    server.on("/diag/bench/gate", HTTP_POST, [](AsyncWebServerRequest *request) {
        const AsyncWebParameter *on = request->getParam("on", true);
        acceptGate.enabled = !on || on->value() != "0";
        request->send(200, "text/plain", acceptGate.enabled ? "gate on" : "gate off");
    });
    // Bench builds only: runs of N webhook test sends / handshakes with the
    // configured TLS settings and their heap phases (Notify/TlsClient.h)
    server.on("/diag/bench/tls", HTTP_GET, [](AsyncWebServerRequest *request) {
        AsyncResponseStream *res = request->beginResponseStream("application/json");
        NotifyTask::benchTlsJson(*res);
        request->send(res);
    });
    server.on("/diag/bench/tls", HTTP_POST, [](AsyncWebServerRequest *request) {
        const String action = param(request, "action");
        if (action == "url")
        {
            const String url = param(request, "url");
            const char *e = NotifyTask::benchTlsUrl(url.c_str());
            request->send(e ? 400 : 200, "text/plain", e ? e : "set");
            return;
        }
        if (action == "run")
        {
            const bool ok = NotifyTask::benchTlsRun(paramU32(request, "count", 1, true), paramU32(request, "gap", 0, true),
                                                    param(request, "hs") == "1", param(request, "nogate") == "1");
            request->send(ok ? 202 : 409, "text/plain", ok ? "started" : "a run is going on");
            return;
        }
        if (action == "stop")
        {
            NotifyTask::benchTlsStop();
            request->send(200, "text/plain", "stopping");
            return;
        }
        request->send(400, "text/plain", "action=url|run|stop");
    });
    // Bench builds only: every task's priority, core, run time (esp_timer
    // us) and stack - CPU shares under load are the difference of two reads
    server.on("/diag/tasks", HTTP_GET, [](AsyncWebServerRequest *request) {
        static TaskStatus_t st[24];
        uint32_t total = 0;
        const UBaseType_t n = uxTaskGetSystemState(st, 24, &total);
        AsyncResponseStream *res = request->beginResponseStream("application/json");
        res->printf("{\"total\":%lu,\"tasks\":[", (unsigned long)total);
        for (UBaseType_t i = 0; i < n; i++)
        {
            res->printf("%s{\"name\":\"%s\",\"prio\":%u,\"core\":%d,\"run\":%lu,\"state\":%d,\"stack\":%lu}",
                        i ? "," : "", st[i].pcTaskName, (unsigned)st[i].uxCurrentPriority, (int)st[i].xCoreID,
                        (unsigned long)st[i].ulRunTimeCounter, (int)st[i].eCurrentState,
                        (unsigned long)st[i].usStackHighWaterMark);
        }
        res->print("]}");
        request->send(res);
    });
#endif
    // Before POST /firmware (that handler also matches "/firmware/...")
    route("/firmware/signed", HTTP_POST, &WebPortal::handleSignedOnlyPost);
    route("/firmware/confirm", HTTP_POST, &WebPortal::handleConfirmPost);
    route("/firmware", HTTP_GET, &WebPortal::handleFirmware);
    server.on(
        "/firmware", HTTP_POST, [this](AsyncWebServerRequest *request) { handleUploadComplete(request); },
        [this](AsyncWebServerRequest *request, String filename, size_t index, uint8_t *data, size_t len, bool final) {
            handleUploadChunk(request, filename, index, data, len, final);
        });
    route("/", HTTP_GET, &WebPortal::handleStatus);
    server.onNotFound([this](AsyncWebServerRequest *request) { handleNotFound(request); });
}

// Reachable without a login: the login page and the shared assets (the
// REST API has its own handler and tokens: Web/ApiServer.h)
static bool isPublic(AsyncWebServerRequest *request)
{
    const String &url = request->url();
    if (url == "/login")
    {
        return request->method() == HTTP_GET || request->method() == HTTP_POST;
    }
    return request->method() == HTTP_GET && (url == "/a.css" || url == "/a.js");
}

void WebPortal::requireLogin(AsyncWebServerRequest *request, ArMiddlewareNext next)
{
    const String &url = request->url();
    if (isPublic(request))
    {
        next();
        return;
    }
    if (!auth.isAuthorized(request))
    {
        if (request->method() != HTTP_GET || url.startsWith("/diag/"))
        {
            request->send(401, "text/plain", "Login required");
            return;
        }
        // Absolute for an access point client: captive portal probes come
        // with foreign host names
        const bool apClient = isSoftApClient(request);
        String target = apClient ? "http://" + uplink->getApIP().toString() + "/login" : String("/login");
        static const char *const pages[] = {"/network", "/keys", "/cost", "/notify", "/system", "/firmware", "/logs",
                                            "/msg/in", "/msg/out", "/send"};
        const char *page = HtmlEscape::safePage(url.c_str(), pages, sizeof(pages) / sizeof(pages[0]));
        if (!apClient && strcmp(page, "/") != 0)
        {
            target += "?next=";
            target += page;
        }
        request->redirect(target);
        return;
    }
    // A fresh device: the password first (an unmounted storage's format
    // before it, Web/WebForms.h)
    if (!WebForms::freshDeviceAllows(url.c_str(), request->method() == HTTP_POST, auth.hasPassword(),
                                     FileSystem::mounted()))
    {
        request->redirect("/password");
        return;
    }
    if (request->method() == HTTP_POST && !formAllowed(request))
    {
        formRefused++;
        logger.warning("Web form refused (form token / origin) from " + request->client()->remoteIP().toString());
        page(request, 403,
             Pages::notice("Form refused", "The form did not come from this session's page (it expired with a new "
                                           "login or came from another site). Open the page again and repeat.",
                           "/", 0));
        return;
    }
    next();
}

// A state-changing POST of a logged-in session (M6, Web/WebForms.h): the
// Origin (when the browser sends one) is this host, and the session's form
// token came with it - in the body, for the firmware upload in the query
// string (the upload's data is handled before the body's fields).
// SameSite=Strict on the cookie already keeps other sites' requests out;
// the token also covers a browser that ignores it. Bench-only endpoints
// (never in a release) are driven by scripts with the cookie alone
bool WebPortal::formAllowed(AsyncWebServerRequest *request)
{
    const String &url = request->url();
#if defined(SMSGW_BENCH_TESTS)
    if (url.startsWith("/diag/bench/") || url == "/diag/fstest")
    {
        return true;
    }
#endif
    const AsyncWebHeader *origin = request->getHeader("Origin");
    const AsyncWebHeader *host = request->getHeader("Host");
    if (!WebForms::originAllowed(origin ? origin->value().c_str() : nullptr, host ? host->value().c_str() : ""))
    {
        return false;
    }
    const AsyncWebParameter *ft = url == "/firmware" ? request->getParam("ft") : request->getParam("ft", true);
    return auth.formTokenOk(request, ft ? ft->value().c_str() : "");
}

// The job's result page once the loop task ran it: the body callback
// answers RESPONSE_TRY_AGAIN until then (the library asks again from the
// connection's poll, in the AsyncTCP task)
static void respondWhenDone(AsyncWebServerRequest *request, const std::shared_ptr<LoopJob> &job,
                            const String &setCookie, const String &formToken)
{
    struct State
    {
        std::shared_ptr<LoopJob> job;
        String token; // the session's form token (a confirm form in extraHtml)
        String page;
        size_t offset = 0;
        bool built = false;
        bool started = false;
        // Best effort: a page may carry a secret (a new API token, shown
        // once) - its text is cleared before the memory goes back
        ~State()
        {
            if (page.length())
            {
                memset((void *)page.c_str(), 0, page.length());
            }
        }
    };
    auto st = std::make_shared<State>();
    st->job = job;
    st->token = formToken;
    AsyncWebServerResponse *r =
        request->beginChunkedResponse("text/html", [st](uint8_t *buffer, size_t maxLen, size_t) -> size_t {
            if (firstByte(st->started, buffer, maxLen))
            {
                return 1;
            }
            if (!st->built)
            {
                if (!st->job->done.load(std::memory_order_acquire))
                {
                    return RESPONSE_TRY_AGAIN;
                }
                LoopJob &j = *st->job;
                st->page = Pages::notice(j.title, j.message, j.back, j.refreshS, j.extraHtml);
                fillMarks(st->page, st->token);
                if (j.extraHtml.length())
                {
                    memset((void *)j.extraHtml.c_str(), 0, j.extraHtml.length()); // see ~State
                }
                st->built = true;
                st->job.reset();
            }
            const size_t n = std::min(maxLen, st->page.length() - st->offset);
            memcpy(buffer, st->page.c_str() + st->offset, n);
            st->offset += n;
            return n;
        });
    htmlHeaders(r);
    if (setCookie.length())
    {
        r->addHeader("Set-Cookie", setCookie);
    }
    request->send(r);
}

static void sendBusy(AsyncWebServerRequest *request)
{
    AsyncWebServerResponse *r = request->beginResponse(503, "text/plain", "Busy - try again in a moment");
    r->addHeader("Retry-After", "1");
    request->send(r);
}

void WebPortal::sendJob(AsyncWebServerRequest *request, const std::shared_ptr<LoopJob> &job, const String &setCookie)
{
    if (!LoopJobs::submit(job))
    {
        sendBusy(request);
        return;
    }
    respondWhenDone(request, job, setCookie, auth.formToken(request));
}

// --- login -------------------------------------------------------------------------------

static const char *const NEXT_PAGES[] = {"/",        "/network", "/keys",   "/cost",    "/notify", "/system",
                                         "/firmware", "/logs",   "/msg/in", "/msg/out", "/send"};
static constexpr size_t NEXT_COUNT = sizeof(NEXT_PAGES) / sizeof(NEXT_PAGES[0]);

void WebPortal::handleLogin(AsyncWebServerRequest *request)
{
    const AsyncWebParameter *p = request->getParam("next");
    const char *next = HtmlEscape::safePage(p ? p->value().c_str() : "/", NEXT_PAGES, NEXT_COUNT);
    sendHtml(request, 200, Pages::login(auth.hasPassword(), "", next));
}

void WebPortal::handleLoginPost(AsyncWebServerRequest *request)
{
    const String next = param(request, "next");
    const char *page = HtmlEscape::safePage(next.c_str(), NEXT_PAGES, NEXT_COUNT);
    unsigned long retryAfter = 0;
    bool lowMemory = false;
    const String token = auth.login(request, param(request, "password"), retryAfter, lowMemory);
    if (lowMemory)
    {
        // the hash was refused memory: not a wrong password, not counted
        sendHtml(request, 503, Pages::login(auth.hasPassword(), WebAuth::LOW_MEMORY_TEXT, page), LOW_MEMORY_RETRY_S);
        return;
    }
    if (token.length() == 0)
    {
        const String error = retryAfter > 0 ? "Too many failed attempts - try again in " + String(retryAfter) + " s"
                                            : String("Wrong password");
        sendHtml(request, 401, Pages::login(auth.hasPassword(), error, page));
        return;
    }
    AsyncWebServerResponse *r = request->beginResponse(302);
    r->addHeader("Location", auth.hasPassword() ? page : "/password");
    r->addHeader("Set-Cookie", WebAuth::cookieFor(token));
    request->send(r);
}

// GET /logout only shows the button (a GET changes nothing; the
// POST carries the form token like every other form)
void WebPortal::handleLogoutPage(AsyncWebServerRequest *request)
{
    page(request, 200,
         Pages::notice("Log out", "End this login session?", "/", 0,
                       "<form method=post action='/logout'>\x01"
                       "<button>Log out</button></form>"));
}

void WebPortal::handleLogout(AsyncWebServerRequest *request)
{
    auth.logout(request);
    AsyncWebServerResponse *r = request->beginResponse(302);
    r->addHeader("Location", "/login");
    r->addHeader("Set-Cookie", WebAuth::cookieFor(""));
    request->send(r);
}

void WebPortal::handlePassword(AsyncWebServerRequest *request)
{
    page(request, 200, Pages::password(auth.hasPassword(), "", isSoftApClient(request), storageNotice()));
}

// The password page's storage block: "" while mounted; the state only
// (the page has the form, stateText() points to the System page)
String WebPortal::storageNotice()
{
    return FileSystem::mounted() ? String() : String("The storage is NOT mounted: nothing can be saved.");
}

void WebPortal::handlePasswordPost(AsyncWebServerRequest *request)
{
    const String password = param(request, "password");
    bool lowMemory = false;
    const String error =
        auth.checkPasswordChange(request, param(request, "current"), password, param(request, "confirm"), lowMemory);
    if (error.length())
    {
        page(request, lowMemory ? 503 : 400,
             Pages::password(auth.hasPassword(), error, isSoftApClient(request), storageNotice()),
             lowMemory ? LOW_MEMORY_RETRY_S : nullptr);
        return;
    }
    // The admin continues with a new session: the cookie goes out with the
    // result, the session is registered by the job (all others end on success)
    const String token = WebAuth::newToken();
    auto job = std::make_shared<LoopJob>();
    WebAuth *a = &auth;
    ConfigManager *cfg = &config;
    Logger *log = &logger;
    job->work = [a, cfg, log, password, token](LoopJob &j) {
        const String hash = WebAuth::hashNewPassword(password);
        j.ok = hash.length() > 0 && cfg->setAdminHash(hash);
        a->replaceSessions(token, j.ok);
        // The hash lives in NVS, apart from the LittleFS partition: it is
        // kept without the storage, but nothing else can be saved then
        const bool storage = FileSystem::mounted();
        j.title = j.ok ? "Password saved" : "Password not saved";
        j.message = !j.ok    ? "Saving the password failed - the old password stays."
                    : storage ? "The admin password was changed; other sessions were logged out."
                              : "The admin password was saved (it is kept apart from the storage). The storage is NOT "
                                "mounted: settings, API keys and messages cannot be saved until it is formatted on "
                                "the System page.";
        j.back = !j.ok ? "/password" : storage ? "/" : "/system";
        j.refreshS = j.ok ? 3 : 0;
        if (j.ok)
        {
            log->info("Admin password changed");
        }
        else
        {
            log->error("Admin password could not be saved");
        }
    };
    sendJob(request, job, WebAuth::cookieFor(token));
}

// --- pages -------------------------------------------------------------------------------

static String resetReasonText()
{
    switch (esp_reset_reason())
    {
    case ESP_RST_POWERON:
        return "power on";
    case ESP_RST_SW:
        return "software restart";
    case ESP_RST_PANIC:
        return "crash (panic)";
    case ESP_RST_INT_WDT:
        return "interrupt watchdog";
    case ESP_RST_TASK_WDT:
        return "task watchdog";
    case ESP_RST_WDT:
        return "watchdog";
    case ESP_RST_BROWNOUT:
        return "brownout";
    case ESP_RST_EXT:
        return "external reset";
    case ESP_RST_DEEPSLEEP:
        return "deep sleep";
    default:
        return "other (" + String((int)esp_reset_reason()) + ")";
    }
}

// The alarms at the top of the Status page (M6): what is wrong, what it
// means for the messages, and the page that deals with it
static void statusAlarms(Pages::StatusView &v, const Modem::Status &m, const StoreTask::View &sv, uint32_t gHour,
                         uint32_t gDay)
{
    const Store::Stats &ss = sv.st;
    if (!FileSystem::mounted())
    {
        v.alarm("e", "The storage partition is not mounted: nothing is stored or sent (" + FileSystem::stateText() +
                         ").",
                "/system", "Format the storage");
    }
    else if (sv.openFailed)
    {
        v.alarm("e", "The message store did not open (read error): messages stay in the modem, the API answers 503; "
                     "tried again every 30 s.",
                "/logs", "Log");
    }
    else if (!StoreTask::ready())
    {
        v.alarm("w", "The message store is being rebuilt after the start: the API answers 503 until it is ready.");
    }
    if (ss.alarmStorage)
    {
        v.alarm("e", String("storage.error - a write failed (") + ss.lastError +
                         "): received messages stay in the modem until they can be stored; /healthz answers 503.",
                "/logs", "Log", true);
    }
    if (ss.alarmStateLost)
    {
        v.alarm("e", "storage.state_lost - the state checkpoint / log was damaged: messages that were queued are "
                     "\"unknown\" now (never sent twice, maybe never sent).",
                "/msg/out", "Sent messages", true);
    }
    if (ss.alarmMissingOb)
    {
        v.alarm("e", "storage.missing_message - a queued message lost its file: it failed with error \"storage\".",
                "/msg/out", "Sent messages", true);
    }
    if (ss.alarmCorrupt)
    {
        v.alarm("w", "storage.corrupt - damaged data was found and skipped (" + String((unsigned long)ss.corruptBytes) +
                         " B); the rest is intact.",
                "/logs", "Log", true);
    }
    if (ss.alarmUnacked)
    {
        v.alarm("e", "inbox.evicted - " + String((unsigned long)ss.unackedEvicted) +
                         " received messages were evicted (quota / retention) before an integration acknowledged "
                         "them. Integrations must acknowledge (POST /api/v1/inbox/ack).",
                "/msg/in", "Received messages", true);
    }
    if (ss.outbox >= 150)
    {
        v.alarm("e", "queue.full - the queue holds 150 messages: POST /sms answers 503 until parts are sent.",
                "/msg/out", "Queue");
    }
    if (m.state == Modem::State::Disabled)
    {
        v.alarm("w", "The modem is switched off in the settings: nothing is sent or received.", "/network",
                "LTE settings");
    }
    else if (!(m.state == Modem::State::Ready && m.sendReady) && !m.quiesced &&
        millis() - m.stateSinceMs > 60000 && millis() > 5 * 60000)
    {
        v.alarm("e", String("The modem cannot send (") + Modem::stateName(m.state) +
                         "): messages wait in the queue. See the modem section below.",
                "/network", "LTE settings");
    }
    if (m.smscKnown && !m.smscOk)
    {
        v.alarm("e", "The SIM has no SMS centre number: sending fails.", "/network", "LTE settings");
    }
    if (m.meTotal > 0 && m.meUsed >= m.meTotal)
    {
        v.alarm("e", "storage.modem_full - the modem's message storage is full: new messages may be refused by "
                     "the network until it is read.");
    }
    if (!v.timeValid)
    {
        v.alarm("w", "No valid clock (neither NTP nor the mobile network yet): the hourly / daily sending limits do "
                     "not roll over and stay frozen until the time is valid; message times are unknown.",
                "/network", "Network");
    }
    if ((gHour && ss.costHour >= gHour) || (gDay && ss.costDay >= gDay))
    {
        v.alarm("w", "The global sending limit is reached: POST /sms answers 429 until the hour / day rolls over.",
                "/cost", "Cost protection");
    }
    if (v.recoveryAp.length())
    {
        v.alarm("w", "The recovery access point is running (~30 kB of memory): notifications wait until it stops.",
                "/system", "System");
    }
    if (v.insecureTls)
    {
        v.alarm("e", "A notification channel uses TLS without verification (insecure): anyone on the network path "
                     "can read and change it.", "/notify", "Notifications");
    }
    if (!v.webhookOk)
    {
        v.alarm("w", "The webhook is failing - events are kept and retried (see Notifications).", "/notify",
                "Notifications");
    }
    if (!v.smtpOk)
    {
        v.alarm("w", "The e-mail channel is failing - see Notifications.", "/notify", "Notifications");
    }
    if (v.firmwareState.length())
    {
        v.alarm("w", "Firmware: " + v.firmwareState, "/firmware", "Firmware");
    }
    if (v.configNote.length())
    {
        v.alarm("w", "Settings: " + v.configNote, "/network", "Network");
    }
#if defined(SMSGW_BENCH_TESTS)
    if (sv.sendsHeld)
    {
        v.alarm("w", "Bench: the real sending is paused.");
    }
#endif
}

void WebPortal::handleStatus(AsyncWebServerRequest *request)
{
    if (rejectLowMemory(request, Pages::STATUS_PAGE, 0, !HeapGuard::statusTlsExempt()))
    {
        return;
    }
    // On the heap (~1.6 kB with the alarms): off the AsyncTCP stack
    std::unique_ptr<Pages::StatusView> vp(new (std::nothrow) Pages::StatusView);
    if (!vp)
    {
        request->send(503, "text/plain", "Low memory, try again");
        return;
    }
    Pages::StatusView &v = *vp;
    v.uptimeS = (uint32_t)(esp_timer_get_time() / 1000000);
    v.resetReason = resetReasonText();
    v.bench = GatewayOta::benchBuild();
    v.uplink = uplink->getActiveName();
    v.ethLink = uplink->ethernetLinkUp();
    v.ethSpeed = uplink->ethernetSpeed();
    const IPAddress eip = uplink->getEthernetIP();
    if (eip != IPAddress())
    {
        v.ethIp = eip.toString();
        v.ethGateway = uplink->getEthernetGateway().toString();
    }
    const ConfigCodec::Settings s = config.settings();
    v.ethStatic = s.ethStatic;
    if (!uplink->stationWanted())
    {
        v.wifi = "off";
    }
    else if (uplink->stationHasIP())
    {
        v.wifi = "connected to \"" + String(s.wifiSsid) + "\", IP " + uplink->getStationIP().toString();
    }
    else
    {
        v.wifi = "connecting to \"" + String(s.wifiSsid) + "\"";
    }
    if (uplink->isApActive())
    {
        v.ap = uplink->getApName() + ", " + uplink->getApIP().toString();
    }
    v.time = uplink->getTimeStatus();
    v.power = powerSource ? powerSource->getName() : "";
    const HeapGuard::Heap heap = HeapGuard::usable();
    v.heapFree = heap.free;
    v.heapLargest = heap.largest;
    v.heapMin = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
    uint32_t left = 0;
    bool failed = false;
    if (GatewayOta::validationPending(&left, &failed))
    {
        v.firmwareState = failed ? String("validation failed - the next restart rolls back")
                                 : "new firmware being validated, " + String(left) + " s left";
    }
    v.configNote = config.loadNote();
    char lora[48];
    const uint8_t st = Peripherals::loraStatusAtBoot();
    snprintf(lora, sizeof(lora), "sleep (status before 0x%02X)", st);
    v.lora = lora;
    v.storageOk = FileSystem::mounted();
    v.storage = FileSystem::stateText();
    if (uplink->isRecoveryAp())
    {
        v.recoveryAp = uplink->getApName() + " (WPA2, " + uplink->getApIP().toString() + ")";
    }
    const Modem::Status m = Modem::status();
    char t2[96];
    snprintf(t2, sizeof(t2), "%s (for %lu s)%s", Modem::stateName(m.state),
             (unsigned long)((millis() - m.stateSinceMs) / 1000),
             m.state == Modem::State::Ready ? (m.quiesced ? ", paused (maintenance)" : m.sendReady ? ", can send" : ", reading its storage") : "");
    v.modemState = t2;
    v.modemOk = m.state == Modem::State::Ready && m.sendReady;
    v.modemError = m.lastError;
    if (m.damaged[0])
    {
        v.modemError += String(v.modemError.length() ? "; " : "") + "damaged record in the modem: " + m.damaged;
    }
    v.modemSim = m.sim[0] ? m.sim : "-";
    if (m.regStat >= 0)
    {
        snprintf(t2, sizeof(t2), "%s%s%s", AtParse::regText(m.regStat), m.op[0] ? ", " : "", m.op);
        v.modemNetwork = t2;
    }
    else
    {
        v.modemNetwork = "-";
    }
    if (m.csq != 99)
    {
        snprintf(t2, sizeof(t2), "CSQ %d (%d dBm)", m.csq, m.dbm);
        v.modemSignal = t2;
    }
    else
    {
        v.modemSignal = "-";
    }
    char me[24] = "ME -", sm[24] = "SIM -";
    if (m.meTotal > 0)
    {
        snprintf(me, sizeof(me), "ME %d/%d", m.meUsed, m.meTotal);
    }
    if (m.smTotal > 0)
    {
        snprintf(sm, sizeof(sm), "SIM %d/%d", m.smUsed, m.smTotal);
    }
    snprintf(t2, sizeof(t2), "%s, %s%s", me, sm, m.smscKnown && !m.smscOk ? ", no SMS centre!" : "");
    v.modemStorage = t2;
    if (m.model[0])
    {
        v.modemInfo = String(m.model) + ", " + m.revision;
    }
    v.timeSource = m.timeSource == Modem::TimeSource::Ntp       ? "NTP"
                   : m.timeSource == Modem::TimeSource::Network ? "mobile network (no NTP yet)"
                                                                : "none";
    const StoreTask::View sv = StoreTask::view();
    const Store::Stats &ss = sv.st;
    char t3[192];
    if (StoreTask::ready())
    {
        snprintf(t3, sizeof(t3), "ready (rebuilt in %lu ms)", (unsigned long)ss.rebuildMs);
        v.storeOk = true;
    }
    else
    {
        snprintf(t3, sizeof(t3), "%s", sv.openFailed ? "FAILED - nothing is stored (see the log)" : "rebuilding");
    }
    v.storeState = t3;
    snprintf(t3, sizeof(t3), "%lu segments, %lu of %lu blocks, next id %lu", (unsigned long)ss.inSegments,
             (unsigned long)ss.inBlocks, (unsigned long)ss.inQuota, (unsigned long)ss.nextInId);
    v.storeIn = t3;
    snprintf(t3, sizeof(t3), "%lu segments, %lu of %lu blocks, next id %lu", (unsigned long)ss.outSegments,
             (unsigned long)ss.outBlocks, (unsigned long)ss.outQuota, (unsigned long)ss.nextOutId);
    v.storeOut = t3;
    snprintf(t3, sizeof(t3), "outbox %lu/150, multi-part parts %lu/64, pending reports %lu/384, evictions %lu",
             (unsigned long)ss.outbox, (unsigned long)ss.reasm, (unsigned long)ss.reports,
             (unsigned long)ss.evictions);
    v.storeQueues = t3;
    snprintf(t3, sizeof(t3), "%lu file operations, %lu kB since boot, the longest %lu ms; %lu checkpoints",
             (unsigned long)ss.fsWrites, (unsigned long)(ss.fsBytes / 1024), (unsigned long)sv.longestWriteMs,
             (unsigned long)ss.checkpoints);
    v.storeWrites = t3;
    snprintf(t3, sizeof(t3), "%08lx%08lx", (unsigned long)(ss.instanceId >> 32), (unsigned long)ss.instanceId);
    v.storeInstance = t3;
    // REST API
    const Api::Counters ac = ApiServer::counters();
    unsigned keys = 0;
    uint32_t gHour = 0, gDay = 0;
    ApiKeys::summary(keys, gHour, gDay);
    snprintf(t3, sizeof(t3), "%u of %u", keys, (unsigned)Api::MAX_KEYS);
    v.apiKeys = t3;
    snprintf(t3, sizeof(t3), "%lu (2xx %lu, 4xx %lu, 5xx %lu); messages accepted %lu, idempotent replays %lu",
             (unsigned long)ac.requests, (unsigned long)ac.ok2xx, (unsigned long)ac.client4xx,
             (unsigned long)ac.server5xx, (unsigned long)ac.sent, (unsigned long)ac.replays);
    v.apiRequests = t3;
    snprintf(t3, sizeof(t3), "invalid token %lu, throttled %lu, sending limit %lu", (unsigned long)ac.unauthorized,
             (unsigned long)ac.throttled, (unsigned long)ac.limited);
    v.apiRefused = t3;
    snprintf(t3, sizeof(t3), "busy %lu, timeout %lu, low memory %lu, not ready %lu, queue full %lu, storage %lu, "
             "maintenance %lu",
             (unsigned long)ac.busy, (unsigned long)ac.timeout, (unsigned long)ac.lowMemory,
             (unsigned long)ac.notReady, (unsigned long)ac.queueFull, (unsigned long)ac.storageError,
             (unsigned long)ac.maintenance);
    v.apiUnavailable = t3;
    char lh[12] = "none", ld[12] = "none";
    if (gHour)
    {
        snprintf(lh, sizeof(lh), "%lu", (unsigned long)gHour);
    }
    if (gDay)
    {
        snprintf(ld, sizeof(ld), "%lu", (unsigned long)gDay);
    }
    snprintf(t3, sizeof(t3), "%lu this hour (limit %s), %lu today (limit %s)", (unsigned long)ss.costHour, lh,
             (unsigned long)ss.costDay, ld);
    v.apiCost = t3;
    v.timeValid = time(nullptr) > 1700000000;
    v.limitsFrozen = !v.timeValid;
    // Notifications (on the heap: ~0.6 kB)
    std::unique_ptr<NotifyTask::View> nv(new (std::nothrow) NotifyTask::View);
    if (nv)
    {
        *nv = NotifyTask::view();
        for (int c = 0; c < 2; c++)
        {
            const NotifyTask::ChannelView &x = nv->ch[c];
            String &out = c ? v.smtp : v.webhook;
            if (!x.enabled)
            {
                out = "off";
                continue;
            }
            snprintf(t3, sizeof(t3), "%s, %s%s%s, backlog %lu, %lu delivered, %lu given up, %lu dropped%s%s", x.state,
                     x.transport, x.verify[0] ? " / " : "", x.verify, (unsigned long)x.backlog,
                     (unsigned long)x.delivered, (unsigned long)x.givenUp, (unsigned long)x.dropped,
                     x.lastError[0] ? "; last error: " : "", x.lastError);
            out = t3;
            (c ? v.smtpOk : v.webhookOk) = !x.lastError[0];
            if (!strcmp(x.verify, "insecure"))
            {
                v.insecureTls = true;
            }
        }
    }
    statusAlarms(v, m, sv, gHour, gDay);
    page(request, 200, Pages::status(v));
}

void WebPortal::handleNetwork(AsyncWebServerRequest *request)
{
    if (rejectLowMemory(request, Pages::NETWORK_PAGE))
    {
        return;
    }
    Pages::NetworkView v;
    v.s = config.settings();
    v.hasWifiPassword = v.s.wifiPassword[0] != '\0';
    v.hasPin = v.s.ltePin[0] != '\0';
    v.s.wifiPassword[0] = '\0'; // secrets never go into a page
    v.s.ltePin[0] = '\0';
    v.pinRejected = config.pinRejected();
    v.apMode = isSoftApClient(request);
    page(request, 200, Pages::network(v, ""));
}

// One form per section; the fields of a hidden part of a form are not
// posted (the page disables them) and keep their stored values
void WebPortal::handleNetworkPost(AsyncWebServerRequest *request)
{
    const String section = param(request, "section");
    struct Form
    {
        String section, mode, ip, mask, gw, dns1, dns2, ssid, pass, apn, pin;
        bool wifi = false, clearPin = false, hasSsid = false, hasApn = false, modem = false;
    };
    Form f;
    f.section = section;
    f.mode = param(request, "mode");
    f.ip = param(request, "ip");
    f.mask = param(request, "mask");
    f.gw = param(request, "gw");
    f.dns1 = param(request, "dns1");
    f.dns2 = param(request, "dns2");
    f.ssid = param(request, "ssid");
    f.pass = param(request, "pass");
    f.apn = param(request, "apn");
    f.pin = param(request, "pin");
    f.wifi = request->hasParam("wifi", true);
    f.clearPin = request->hasParam("clearpin", true);
    f.modem = request->hasParam("modem", true);
    f.hasSsid = request->hasParam("ssid", true);
    f.hasApn = request->hasParam("apn", true);
    for (String *t : {&f.ip, &f.mask, &f.gw, &f.dns1, &f.dns2, &f.apn, &f.pin})
    {
        t->trim();
    }

    // The change, applied to the settings as they are when the job runs
    auto apply = [](const Form &f, ConfigCodec::Settings &s) -> const char * {
        if (f.section == "ethernet")
        {
            s.ethStatic = f.mode == "static";
            if (s.ethStatic)
            {
                if (!ConfigCodec::copy(s.ethIp, sizeof(s.ethIp), f.ip.c_str()) ||
                    !ConfigCodec::copy(s.ethMask, sizeof(s.ethMask), f.mask.c_str()) ||
                    !ConfigCodec::copy(s.ethGateway, sizeof(s.ethGateway), f.gw.c_str()) ||
                    !ConfigCodec::copy(s.ethDns1, sizeof(s.ethDns1), f.dns1.c_str()) ||
                    !ConfigCodec::copy(s.ethDns2, sizeof(s.ethDns2), f.dns2.c_str()))
                {
                    return "An address is too long";
                }
            }
            return nullptr;
        }
        if (f.section == "wifi")
        {
            s.wifiEnabled = f.wifi;
            if (f.hasSsid)
            {
                const bool sameNetwork = strcmp(s.wifiSsid, f.ssid.c_str()) == 0;
                if (!ConfigCodec::copy(s.wifiSsid, sizeof(s.wifiSsid), f.ssid.c_str()))
                {
                    return "The network name has at most 32 bytes";
                }
                // An empty password for the same network keeps the stored one
                if (f.pass.length() > 0 || !sameNetwork)
                {
                    if (!ConfigCodec::copy(s.wifiPassword, sizeof(s.wifiPassword), f.pass.c_str()))
                    {
                        return "The WiFi password is too long";
                    }
                }
            }
            return nullptr;
        }
        if (f.section == "lte")
        {
            s.modemEnabled = f.modem;
            if (f.hasApn && !ConfigCodec::copy(s.lteApn, sizeof(s.lteApn), f.apn.c_str()))
            {
                return "The APN has at most 63 characters";
            }
            if (f.pin.length() > 0)
            {
                if (!ConfigCodec::copy(s.ltePin, sizeof(s.ltePin), f.pin.c_str()))
                {
                    return "The SIM PIN has 4 to 8 digits";
                }
            }
            else if (f.clearPin)
            {
                s.ltePin[0] = '\0';
            }
            return nullptr;
        }
        return "Unknown settings section";
    };

    // Checked here for an immediate answer; save() checks again
    ConfigCodec::Settings preview = config.settings();
    const char *error = apply(f, preview);
    if (!error)
    {
        error = ConfigCodec::check(preview);
    }
    if (error)
    {
        Pages::NetworkView v;
        v.s = config.settings();
        v.hasWifiPassword = v.s.wifiPassword[0] != '\0';
        v.hasPin = v.s.ltePin[0] != '\0';
        v.s.wifiPassword[0] = '\0';
        v.s.ltePin[0] = '\0';
        v.pinRejected = config.pinRejected();
        v.apMode = isSoftApClient(request);
        page(request, 400, Pages::network(v, error));
        return;
    }

    auto job = std::make_shared<LoopJob>();
    WebPortal *self = this;
    job->work = [self, f, apply](LoopJob &j) {
        ConfigCodec::Settings s = self->config.settings();
        const bool pinChanged = f.section == "lte" && (f.pin.length() > 0 || f.clearPin);
        const char *e = apply(f, s);
        if (!e)
        {
            e = self->config.save(s);
        }
        j.ok = e == nullptr;
        j.back = "/network";
        if (!j.ok)
        {
            j.title = "Not saved";
            j.message = e;
            return;
        }
        if (pinChanged && self->config.pinRejected() && !self->config.setPinRejected(false))
        {
            // The new PIN is stored but the "refused" flag could not be
            // cleared: it would never be tried
            j.ok = false;
            j.title = "Saved with an error";
            j.message = "The PIN was saved, but the flag of the refused PIN could not be cleared - save it again.";
            return;
        }
        j.title = "Saved";
        if (f.section == "lte")
        {
            self->logger.info("LTE settings saved (modem " + String(s.modemEnabled ? "on" : "off") + ", APN " +
                              String(s.lteApn[0] ? s.lteApn : "automatic") + ")");
            Modem::settingsChanged();
            if (pinChanged)
            {
                Modem::pinSaved();
            }
            j.message = s.modemEnabled ? "LTE settings saved. A new APN or PIN applies at the next start of the modem."
                                       : "LTE settings saved. The modem is switched off.";
            j.refreshS = 3;
            return;
        }
        self->logger.info("Network settings saved (" + f.section + ") - restarting");
        const String note = self->restartNote();
        j.message = note.length() ? "Saved - the gateway restarts." + note
                                  : String("Saved - the gateway restarts in a few seconds.");
        if (f.section == "ethernet" && s.ethStatic)
        {
            j.message += String(" New address: ") + s.ethIp;
            j.back = String("http://") + s.ethIp + "/network";
        }
        j.refreshS = self->restartRefreshS();
        self->scheduleRestart();
    };
    sendJob(request, job);
}

void WebPortal::handleSystem(AsyncWebServerRequest *request)
{
    if (rejectLowMemory(request, Pages::SYSTEM_PAGE))
    {
        return;
    }
    const ConfigCodec::Settings s = config.settings();
    Pages::SystemView v;
    v.timezone = s.timezone;
    v.recoveryAp = s.recoveryAp;
    v.apName = uplink->getApName();
    v.apPassphrase = config.apPassphrase(); // a logged-in admin only (middleware)
    v.storageMounted = FileSystem::mounted();
    v.storage = FileSystem::stateText();
    page(request, 200, Pages::system(v, ""));
}

void WebPortal::handleRecoveryPost(AsyncWebServerRequest *request)
{
    const bool on = request->hasParam("recovery", true);
    auto job = std::make_shared<LoopJob>();
    WebPortal *self = this;
    job->work = [self, on](LoopJob &j) {
        ConfigCodec::Settings s = self->config.settings();
        s.recoveryAp = on;
        const char *e = self->config.save(s);
        j.ok = e == nullptr;
        j.back = "/system";
        j.title = j.ok ? "Saved" : "Not saved";
        j.message = j.ok ? String(on ? "Recovery access point on - the gateway restarts."
                                     : "Recovery access point off - the gateway restarts.") +
                               self->restartNote()
                         : String(e);
        if (j.ok)
        {
            self->logger.warning(on ? "Recovery access point after boot: on" : "Recovery access point after boot: off");
            j.refreshS = self->restartRefreshS();
            self->scheduleRestart();
        }
    };
    sendJob(request, job);
}

// A new random recovery passphrase (applies at the next start of the AP)
void WebPortal::handlePassphrasePost(AsyncWebServerRequest *request)
{
    auto job = std::make_shared<LoopJob>();
    WebPortal *self = this;
    job->work = [self](LoopJob &j) {
        j.ok = self->config.newApPassphrase();
        j.back = "/system";
        j.title = j.ok ? "New passphrase" : "Not saved";
        j.message = j.ok ? String("A new recovery passphrase was generated; it applies from the next start of the "
                                  "recovery access point. It is shown on the System page.")
                         : String("Saving the new passphrase failed - the old one stays.");
        j.refreshS = j.ok ? 3 : 0;
    };
    sendJob(request, job);
}

// Formatting the storage: an explicit admin action, only offered while it
// is not mounted (FileSystem.h); on a fresh device also before the password
void WebPortal::handleFormatPost(AsyncWebServerRequest *request)
{
    const char *back = auth.hasPassword() ? "/system" : "/password";
    if (!request->hasParam("confirm", true))
    {
        formError(request, "Not formatted", "Tick the confirmation to format the storage.", back);
        return;
    }
    if (FileSystem::mounted())
    {
        formError(request, "Not formatted", "The storage is mounted - nothing to format.", back);
        return;
    }
    auto job = std::make_shared<LoopJob>();
    WebPortal *self = this;
    // A fresh device formats before it has a password (Web/WebForms.h):
    // it goes on to the password page
    const bool fresh = !auth.hasPassword();
    job->work = [self, fresh](LoopJob &j) {
        j.back = fresh ? "/password" : "/system";
        // Checked again here: a second POST queued before the first job ran
        // (a double click, another session) must not format the storage the
        // first one has just formatted and mounted
        if (FileSystem::mounted())
        {
            j.ok = false;
            j.title = "Not formatted";
            j.message = "The storage is already mounted - nothing formatted.";
            return;
        }
        self->logger.warning(fresh ? "Formatting the storage (fresh device, before the password)"
                                   : "Formatting the storage (admin action)");
        j.ok = FileSystem::format();
        j.title = j.ok ? "Storage formatted" : "Formatting failed";
        j.message = j.ok ? String(fresh ? "The storage was formatted and mounted. Now set the admin password."
                                        : "The storage was formatted and mounted. Save the settings again.")
                         : String("Formatting failed - the flash may be damaged.");
        (j.ok ? self->logger.warning(j.message) : self->logger.error(j.message));
    };
    sendJob(request, job);
}

void WebPortal::handleTimezonePost(AsyncWebServerRequest *request)
{
    const String tz = param(request, "tz");
    if (TimeZones::find(tz.c_str()) < 0)
    {
        formError(request, "Not saved", "Unknown time zone.", "/system");
        return;
    }
    auto job = std::make_shared<LoopJob>();
    WebPortal *self = this;
    job->work = [self, tz](LoopJob &j) {
        ConfigCodec::Settings s = self->config.settings();
        ConfigCodec::copy(s.timezone, sizeof(s.timezone), tz.c_str());
        const char *e = self->config.save(s);
        j.ok = e == nullptr;
        j.back = "/system";
        j.title = j.ok ? "Saved" : "Not saved";
        j.message = j.ok ? "Time zone set to " + tz + "." : String(e);
        j.refreshS = j.ok ? 2 : 0;
        if (j.ok)
        {
            setenv("TZ", self->config.posixTimezone().c_str(), 1);
            tzset();
            self->logger.info("Time zone set to " + tz);
        }
    };
    sendJob(request, job);
}

void WebPortal::handleRestartPost(AsyncWebServerRequest *request)
{
    logger.info("Restart requested in the web interface");
    const uint32_t reload = restartRefreshS();
    const String reloadS = String((unsigned long)reload);
    page(request, 200,
         Pages::notice("Restarting", "The gateway restarts - this page reloads in " + reloadS + " s." + restartNote(),
                       "/", (uint16_t)reload));
    scheduleRestart();
}

void WebPortal::handleLogs(AsyncWebServerRequest *request)
{
    // Streamed piece by piece: the whole log as HTML never sits in RAM
    // Paged by record number from the newest at the start: entries logged
    // while the page streams are neither repeated nor make others skipped;
    // the page ends at the first entry that left the ring meanwhile
    struct Stream
    {
        String pending;
        size_t offset = 0;
        size_t entry = 0;
        uint32_t seq = 0;
        bool any = false;
        uint8_t phase = 0; // 0 head, 1 entries, 2 tail, 3 done
        String token;      // the session's form token (the Clear form)
        int level = 4;     // the most detailed level shown (WebForms::logLevel)
        unsigned refreshS = 0;
        size_t shown = 0;
    };
    if (rejectLowMemory(request, HeapGuard::STREAMED_PAGE_PEAK / 2))
    {
        return;
    }
    auto state = std::make_shared<Stream>();
    state->seq = Logger::newestSeq(state->any);
    const AsyncWebParameter *lv = request->getParam("level");
    const AsyncWebParameter *rf = request->getParam("refresh");
    state->level = WebForms::logLevel(lv ? lv->value().c_str() : nullptr);
    state->refreshS = WebForms::refreshSeconds(rf ? rf->value().c_str() : nullptr);
    state->token = auth.formToken(request);
    AsyncWebServerResponse *r =
        request->beginChunkedResponse("text/html", [state](uint8_t *buffer, size_t maxLen, size_t) -> size_t {
            while (state->offset >= state->pending.length())
            {
                state->offset = 0;
                if (state->phase == 0)
                {
                    state->pending = Pages::logsHead(state->level, state->refreshS);
                    fillMarks(state->pending, state->token);
                    state->phase = 1;
                }
                else if (state->phase == 1)
                {
                    LogEntry entry;
                    if (state->any && Logger::copyBySeq(state->seq - (uint32_t)state->entry, entry))
                    {
                        state->entry++;
                        if ((int)entry.level > state->level)
                        {
                            state->pending = String(); // filtered out
                            continue;
                        }
                        state->pending = Pages::logEntry(entry);
                        state->shown++;
                    }
                    else
                    {
                        state->pending = state->shown == 0 ? "<p>No entries</p>" : "";
                        state->phase = 2;
                    }
                }
                else if (state->phase == 2)
                {
                    state->pending = Pages::logsTail();
                    state->phase = 3;
                }
                else
                {
                    return 0;
                }
            }
            const size_t n = std::min(maxLen, state->pending.length() - state->offset);
            memcpy(buffer, state->pending.c_str() + state->offset, n);
            state->offset += n;
            return n;
        });
    htmlHeaders(r);
    request->send(r);
}

void WebPortal::handleLogsClear(AsyncWebServerRequest *request)
{
    logger.clearLogs();
    logger.info("Log cleared in the web interface");
    request->redirect("/logs");
}

void WebPortal::handleFirmware(AsyncWebServerRequest *request)
{
    if (rejectLowMemory(request, Pages::FIRMWARE_PAGE))
    {
        return;
    }
    const GatewayOta::View g = GatewayOta::view(auth.sessionTag(request));
    Pages::FirmwareView v;
    v.signedOnly = config.settings().signedOnly;
    v.bench = GatewayOta::benchBuild();
    v.runningSig = g.runningSig;
    v.validating = g.validating;
    v.validateLeftS = g.validateLeftS;
    v.validateFailed = g.validateFailed;
    v.waiting = g.waiting;
    v.waitingMine = g.waitingMine;
    v.waitingText = g.waitingText;
    v.waitingDigest = g.waitingDigest;
    v.waitingLeftS = g.waitingLeftS;
    v.lastText = g.lastText;
    for (size_t i = 0; i < GatewayOta::keyCount(); i++)
    {
        const uint32_t id = GatewayOta::keys()[i].keyId;
        if (id)
        {
            char t[12];
            snprintf(t, sizeof(t), "%08lx", (unsigned long)id);
            if (v.keys.length())
            {
                v.keys += ", ";
            }
            v.keys += t;
        }
    }
    v.uploadBusy = otaOwner != nullptr;
    page(request, 200, Pages::firmware(v));
}

void WebPortal::handleSignedOnlyPost(AsyncWebServerRequest *request)
{
    const bool on = request->hasParam("signedonly", true);
    auto job = std::make_shared<LoopJob>();
    WebPortal *self = this;
    job->work = [self, on](LoopJob &j) {
        ConfigCodec::Settings s = self->config.settings();
        s.signedOnly = on;
        const char *e = self->config.save(s);
        j.ok = e == nullptr;
        j.back = "/firmware";
        j.title = j.ok ? "Saved" : "Not saved";
        j.message = j.ok ? String(on ? "Signed images only: on - unsigned images are refused."
                                     : "Signed images only: off - unsigned images need a confirmation.")
                         : String(e);
        j.refreshS = j.ok ? 2 : 0;
        if (j.ok)
        {
            self->logger.warning(on ? "Signed images only: on" : "Signed images only: off");
            if (on)
            {
                GatewayOta::signedOnlyOn();
            }
        }
    };
    sendJob(request, job);
}

void WebPortal::handleConfirmPost(AsyncWebServerRequest *request)
{
    const String image = param(request, "image");
    const uint64_t session = auth.sessionTag(request);
    if (restart.requested())
    {
        formError(request, "Not installed", "The gateway is about to restart.", "/firmware");
        return;
    }
    uint32_t validLeft = 0;
    bool validFailed = false;
    if (GatewayOta::validationPending(&validLeft, &validFailed))
    {
        formError(request, "Not installed", GatewayOta::pendingText(validLeft, validFailed), "/firmware");
        return;
    }
    auto job = std::make_shared<LoopJob>();
    WebPortal *self = this;
    job->work = [self, image, session](LoopJob &j) {
        const String error = GatewayOta::confirm(image.c_str(), session, self->config.settings().signedOnly);
        j.ok = error.length() == 0;
        j.back = j.ok ? "/" : "/firmware";
        j.title = j.ok ? "Installing" : "Not installed";
        j.message = j.ok ? String("The confirmed firmware was activated - the gateway restarts.") : error;
        j.refreshS = j.ok ? 20 : 0;
        if (j.ok)
        {
            self->scheduleRestart();
        }
    };
    sendJob(request, job);
}

// AsyncTCP task
void WebPortal::abortUpload(const String &reason)
{
    if (otaWriter)
    {
        otaWriter->abort();
        otaWriter.reset();
    }
    FlashPermit::endQuiesce(otaQuiesce);
    if (otaError.length() == 0)
    {
        otaError = reason;
    }
    logger.warning("Firmware upload aborted: " + reason);
}

void WebPortal::handleUploadChunk(AsyncWebServerRequest *request, const String &filename, size_t index,
                                  uint8_t *data, size_t len, bool final)
{
    // Upload data arrives before the middleware runs: the login is checked
    // when a request takes the upload (index 0). One upload at a time; data
    // of any other request is ignored (its completion answers 409 / 401)
    if (otaOwner != request)
    {
        if (index > 0 || otaOwner != nullptr || !auth.hasPassword() || !auth.isAuthorized(request) ||
            !formAllowed(request))
        {
            return;
        }
    }
    else if (index == 0 && otaSawFile)
    {
        // A second file in the same upload: nothing of it is installed
        if (otaWriter)
        {
            abortUpload("only one firmware file per upload");
        }
        return;
    }
    if (index == 0)
    {
        otaOwner = request;
        otaSawFile = true;
        otaFileDone = false;
        otaError = "";
        otaSession = auth.sessionTag(request);
        request->onDisconnect([this, request]() {
            if (otaOwner == request)
            {
                if (otaWriter)
                {
                    abortUpload("the client disconnected");
                }
                otaOwner = nullptr;
                otaSawFile = false;
            }
        });
        if (restart.requested())
        {
            otaError = "the gateway is about to restart - upload again after the restart";
            return;
        }
        // (a running firmware still being validated: Writer::begin refuses)
        auto writer = std::make_shared<GatewayOta::Writer>();
        String error;
        if (!writer->begin(error))
        {
            otaError = error;
            logger.warning("Firmware upload refused: " + error);
            return;
        }
        otaWriter = writer;
        otaQuiesce = FlashPermit::beginQuiesce(UPLOAD_IDLE_MS);
        logger.info("Firmware upload started: " + filename);
    }
    if (otaError.length() || !otaWriter || otaFileDone)
    {
        return;
    }
    if (len)
    {
        String error;
        if (!otaWriter->write(data, len, error))
        {
            abortUpload(error);
            return;
        }
        FlashPermit::touchQuiesce();
    }
    if (final)
    {
        otaFileDone = true;
        logger.info("Firmware upload received: " + String((unsigned long)otaWriter->received()) + " B");
    }
}

void WebPortal::handleUploadComplete(AsyncWebServerRequest *request)
{
    if (otaOwner != request)
    {
        page(request, 409,
                 Pages::notice("Not installed", "No upload by this request (another upload is running?)", "/firmware",
                               0));
        return;
    }
    otaOwner = nullptr;
    otaSawFile = false;
    if (otaError.length() || !otaFileDone || !otaWriter)
    {
        const String reason = otaError.length() ? otaError : String("no firmware file received");
        if (otaWriter)
        {
            abortUpload(reason);
        }
        FlashPermit::endQuiesce(otaQuiesce);
        otaError = "";
        page(request, 400, Pages::notice("Not installed", "Firmware upload failed: " + reason, "/firmware", 0));
        return;
    }
    std::shared_ptr<GatewayOta::Writer> writer = otaWriter;
    otaWriter.reset();
    const uint64_t session = otaSession;
    const uint32_t quiesce = otaQuiesce; // ends only this upload's period
    auto job = std::make_shared<LoopJob>();
    WebPortal *self = this;
    job->work = [self, writer, session, quiesce](LoopJob &j) {
        const GatewayImage::Outcome o = writer->finish();
        j.back = "/firmware";
        if (o.cls == GatewayImage::Class::Refused)
        {
            FlashPermit::endQuiesce(quiesce);
            j.title = "Not installed";
            j.message = String("Firmware refused: ") + o.text;
            (o.severe ? self->logger.error(j.message) : self->logger.warning(j.message));
            return;
        }
        const GatewayOta::Result r = GatewayOta::conclude(*writer, o, session, self->config.settings().signedOnly);
        FlashPermit::endQuiesce(quiesce);
        j.message = r.message;
        switch (r.action)
        {
        case GatewayImage::Activation::Activate:
            j.ok = r.activated;
            j.title = r.activated ? "Installing" : "Not installed";
            if (r.activated)
            {
                j.back = "/";
                j.refreshS = 20;
                self->scheduleRestart();
            }
            break;
        case GatewayImage::Activation::Confirm:
            j.ok = true;
            j.title = "Confirmation needed";
            j.extraHtml = Pages::confirmForm(r.digestHex);
            break;
        default:
            j.title = "Not installed";
            break;
        }
    };
    if (!LoopJobs::submit(job))
    {
        writer->abort();
        FlashPermit::endQuiesce(quiesce);
        sendBusy(request);
        return;
    }
    respondWhenDone(request, job, String(), auth.formToken(request));
}

// --- API keys and cost protection ----------------------------------------------------------

void WebPortal::handleKeys(AsyncWebServerRequest *request)
{
    if (rejectLowMemory(request, Pages::KEYS_PAGE))
    {
        return;
    }
    // On the heap: the key table (~0.6 kB) and the store view stay off the AsyncTCP stack
    std::unique_ptr<Pages::KeysView> v(new (std::nothrow) Pages::KeysView);
    std::unique_ptr<StoreTask::View> sv(new (std::nothrow) StoreTask::View);
    if (!v || !sv)
    {
        request->send(503, "text/plain", "Low memory, try again");
        return;
    }
    v->cfg = ApiKeys::snapshot();
    *sv = StoreTask::view();
    v->partsHour = sv->st.costHour;
    v->partsDay = sv->st.costDay;
    v->timeValid = time(nullptr) > 1700000000;
    v->bench = GatewayOta::benchBuild();
    page(request, 200, Pages::keys(*v, ""));
}

static uint32_t formU32(AsyncWebServerRequest *request, const char *name, bool &ok)
{
    const String v = param(request, name);
    if (v.length() == 0)
    {
        return 0;
    }
    char *end = nullptr;
    const unsigned long n = strtoul(v.c_str(), &end, 10);
    if (!end || *end || n > 1000000 || v[0] == '-')
    {
        ok = false;
        return 0;
    }
    return (uint32_t)n;
}

void WebPortal::handleKeysCreate(AsyncWebServerRequest *request)
{
    const String name = param(request, "name");
    const uint8_t scopes = (uint8_t)((request->hasParam("send", true) ? Api::SCOPE_SEND : 0) |
                                     (request->hasParam("read", true) ? Api::SCOPE_READ : 0) |
                                     (request->hasParam("admin", true) ? Api::SCOPE_ADMIN : 0));
    bool ok = true;
    const uint32_t hour = formU32(request, "hour", ok), day = formU32(request, "day", ok);
    if (!ok)
    {
        formError(request, "Key not created", "Limits: whole numbers 0 .. 1000000 (0 = only the global limit).",
                  "/keys");
        return;
    }
    if (name.length() == 0 || name.length() > 24)
    {
        formError(request, "Key not created", "The name needs 1 to 24 characters.", "/keys");
        return;
    }
    if (!scopes)
    {
        formError(request, "Key not created", "Choose at least one scope (send, read, admin).", "/keys");
        return;
    }
    auto job = std::make_shared<LoopJob>();
    job->work = [name, scopes, hour, day](LoopJob &j) {
        char token[Api::TOKEN_LEN + 1];
        int slot = -1;
        const char *e = ApiKeys::create(name.c_str(), scopes, hour, day, token, slot);
        j.ok = e == nullptr;
        j.back = "/keys";
        j.title = j.ok ? "Key created" : "Key not created";
        j.message = j.ok ? String("The key \"") + name + "\" was created." : String(e);
        if (j.ok)
        {
            j.extraHtml = Pages::tokenHtml(token, slot);
        }
        memset(token, 0, sizeof(token));
    };
    sendJob(request, job);
}

static bool keyRef(AsyncWebServerRequest *request, int &slot, uint32_t &uid)
{
    bool ok = true;
    slot = (int)formU32(request, "slot", ok);
    const String u = param(request, "uid");
    uid = (uint32_t)strtoul(u.c_str(), nullptr, 10);
    return ok && slot >= 0 && slot < (int)Api::MAX_KEYS && uid != 0;
}

void WebPortal::handleKeysRevoke(AsyncWebServerRequest *request)
{
    int slot;
    uint32_t uid;
    if (!keyRef(request, slot, uid))
    {
        formError(request, "Not revoked", "Unknown key.", "/keys");
        return;
    }
    auto job = std::make_shared<LoopJob>();
    job->work = [slot, uid](LoopJob &j) {
        const char *e = ApiKeys::revoke(slot, uid);
        j.ok = e == nullptr;
        j.back = "/keys";
        j.title = j.ok ? "Key revoked" : "Not revoked";
        j.message = j.ok ? String("The key was revoked; its token is refused from now on.") : String(e);
        j.refreshS = j.ok ? 2 : 0;
    };
    sendJob(request, job);
}

void WebPortal::handleKeysLimits(AsyncWebServerRequest *request)
{
    int slot;
    uint32_t uid;
    bool ok = keyRef(request, slot, uid);
    const uint32_t hour = formU32(request, "hour", ok), day = formU32(request, "day", ok);
    if (!ok)
    {
        formError(request, "Not saved", "Unknown key, or the limits are not whole numbers 0 .. 1000000.", "/keys");
        return;
    }
    auto job = std::make_shared<LoopJob>();
    job->work = [slot, uid, hour, day](LoopJob &j) {
        const char *e = ApiKeys::setLimits(slot, uid, hour, day);
        j.ok = e == nullptr;
        j.back = "/keys";
        j.title = j.ok ? "Saved" : "Not saved";
        j.message = j.ok ? String("The key's limits were saved.") : String(e);
        j.refreshS = j.ok ? 2 : 0;
    };
    sendJob(request, job);
}

void WebPortal::handleCostPost(AsyncWebServerRequest *request)
{
    Api::CostSettings c;
    const char *bad = nullptr;
    const String prefixes = param(request, "prefixes"), exceptions = param(request, "exceptions");
    if (!Api::parseList(prefixes.c_str(), c.prefixes, Api::PREFIX_MAX, bad))
    {
        formError(request, "Not saved", "Allowed prefixes: at most 8, each + and up to 7 digits, comma separated.", "/cost");
        return;
    }
    if (!Api::parseList(exceptions.c_str(), c.exceptions, Api::EXCEPTION_MAX, bad))
    {
        formError(request, "Not saved", "Exceptions: at most 8, each + and up to 15 digits, comma separated.", "/cost");
        return;
    }
    bool ok = true;
    c.globalHour = formU32(request, "hour", ok);
    c.globalDay = formU32(request, "day", ok);
    if (!ok)
    {
        formError(request, "Not saved", "Limits: whole numbers 0 .. 1000000 (0 = no limit).", "/cost");
        return;
    }
    auto job = std::make_shared<LoopJob>();
    job->work = [c](LoopJob &j) {
        const char *e = ApiKeys::setCost(c);
        j.ok = e == nullptr;
        j.back = "/cost";
        j.title = j.ok ? "Saved" : "Not saved";
        j.message = j.ok ? String("The cost protection settings were saved.") : String(e);
        j.refreshS = j.ok ? 2 : 0;
    };
    sendJob(request, job);
}

// --- notifications (webhook, e-mail) ---------------------------------------------------------

void WebPortal::handleNotify(AsyncWebServerRequest *request)
{
    if (rejectLowMemory(request, Pages::NOTIFY_PAGE))
    {
        return;
    }
    // On the heap: the settings (~1 kB) and the status stay off the AsyncTCP stack
    std::unique_ptr<Pages::NotifyView> v(new (std::nothrow) Pages::NotifyView);
    if (!v)
    {
        request->send(503, "text/plain", "Low memory, try again");
        return;
    }
    NotifyTask::settings(v->cfg);
    v->st = NotifyTask::view();
    page(request, 200, Pages::notify(*v, ""));
    memset(v->cfg.pass, 0, sizeof(v->cfg.pass)); // never shown; wiped from the copy
    memset(v->cfg.secret, 0, sizeof(v->cfg.secret));
    for (auto &h : v->cfg.headers)
    {
        memset(h.value, 0, sizeof(h.value));
    }
}

static bool formCopy(AsyncWebServerRequest *request, const char *name, char *out, size_t cap)
{
    const String v = param(request, name);
    if (v.length() >= cap)
    {
        return false;
    }
    memcpy(out, v.c_str(), v.length() + 1);
    return true;
}

static uint8_t formEvents(AsyncWebServerRequest *request, char p)
{
    char r[3] = {p, 'r', 0}, st[3] = {p, 's', 0}, y[3] = {p, 'y', 0};
    return (uint8_t)((request->hasParam(r, true) ? Notify::F_RECEIVED : 0) |
                     (request->hasParam(st, true) ? Notify::F_STATUS : 0) |
                     (request->hasParam(y, true) ? Notify::F_SYSTEM : 0));
}

// A channel's TLS verification and fingerprint from the form (the CA is its
// own form); false = unknown mode / a fingerprint that does not parse
static bool formTls(AsyncWebServerRequest *request, const char *prefix, Notify::TlsSettings &t)
{
    char id[12];
    snprintf(id, sizeof(id), "%stv", prefix);
    const String m = param(request, id);
    snprintf(id, sizeof(id), "%spin", prefix);
    const String pin = param(request, id);
    static const char *const K[] = {"bundle", "ca", "pin", "insecure"};
    t.verify = 0;
    bool known = m.length() == 0; // an old form: the default
    for (uint8_t i = 0; i < 4; i++)
    {
        if (m == K[i])
        {
            t.verify = i;
            known = true;
        }
    }
    t.pinSet = false;
    memset(t.pin, 0, sizeof(t.pin));
    if (pin.length())
    {
        if (!Notify::parseFingerprint(pin.c_str(), t.pin))
        {
            return false;
        }
        t.pinSet = true;
    }
    return known;
}

// The settings change runs in the loop task (flash permit, design 2): the
// current settings there, the form's fields applied, validated, saved
static std::shared_ptr<LoopJob> notifyJob(const std::shared_ptr<Notify::Config> &form, bool webhook, bool keepSecret,
                                          bool keepPass)
{
    auto job = std::make_shared<LoopJob>();
    job->work = [form, webhook, keepSecret, keepPass](LoopJob &j) {
        std::unique_ptr<Notify::Config> c(new (std::nothrow) Notify::Config);
        if (!c)
        {
            j.title = "Not saved";
            j.message = "Low memory - try again";
            j.back = "/notify";
            return;
        }
        NotifyTask::settings(*c);
        if (webhook)
        {
            // A stored header value is never shown, so an empty field keeps
            // it - but only for the same header name and the same receiver
            // (scheme, host, port): a credential never follows a renamed
            // header or a changed URL without being typed again
            const bool sameReceiver = Notify::sameReceiver(c->url, form->url);
            for (size_t i = 0; i < Notify::HEADERS_MAX; i++)
            {
                const Notify::HttpHeader &f = form->headers[i];
                if (f.name[0] && !f.value[0] && c->headers[i].value[0] &&
                    (!sameReceiver || !Notify::sameName(f.name, c->headers[i].name)))
                {
                    j.title = "Not saved";
                    j.message = String("Enter the value of the header \"") + f.name +
                                "\" again: its name or the webhook's receiver (scheme, host, port) changed, and a "
                                "stored value is not passed on to another header or receiver.";
                    j.back = "/notify";
                    memset(c->pass, 0, sizeof(c->pass));
                    memset(c->secret, 0, sizeof(c->secret));
                    memset(form->pass, 0, sizeof(form->pass));
                    memset(form->secret, 0, sizeof(form->secret));
                    for (size_t k = 0; k < Notify::HEADERS_MAX; k++)
                    {
                        memset(c->headers[k].value, 0, sizeof(c->headers[k].value));
                        memset(form->headers[k].value, 0, sizeof(form->headers[k].value));
                    }
                    return;
                }
            }
            c->whEnabled = form->whEnabled;
            memcpy(c->url, form->url, sizeof(c->url));
            c->whEvents = form->whEvents;
            c->heartbeatMin = form->heartbeatMin;
            if (!keepSecret)
            {
                memcpy(c->secret, form->secret, sizeof(c->secret));
            }
            const uint16_t caLen = c->whTls.caLen; // the CA has its own form
            c->whTls = form->whTls;
            c->whTls.caLen = caLen;
            for (size_t i = 0; i < Notify::HEADERS_MAX; i++)
            {
                // a value left empty keeps the stored one (the same name and
                // receiver: checked above); an empty name removes the header
                const Notify::HttpHeader old = c->headers[i];
                c->headers[i] = form->headers[i];
                if (!form->headers[i].name[0])
                {
                    c->headers[i] = Notify::HttpHeader();
                }
                else if (!form->headers[i].value[0])
                {
                    memcpy(c->headers[i].value, old.value, sizeof(old.value));
                }
            }
        }
        else
        {
            // the stored settings kept aside on the heap (~1.8 kB, the loop task's stack)
            std::unique_ptr<Notify::Config> kp(new (std::nothrow) Notify::Config(*c));
            if (!kp)
            {
                j.title = "Not saved";
                j.message = "Low memory - try again";
                j.back = "/notify";
                return;
            }
            const Notify::Config &keep = *kp;
            *c = *form;
            // the webhook part stays as it is
            c->whEnabled = keep.whEnabled;
            memcpy(c->url, keep.url, sizeof(c->url));
            memcpy(c->secret, keep.secret, sizeof(c->secret));
            c->whEvents = keep.whEvents;
            c->heartbeatMin = keep.heartbeatMin;
            c->whTls = keep.whTls;
            memcpy(c->headers, keep.headers, sizeof(c->headers));
            c->smtpTls.caLen = keep.smtpTls.caLen; // the CA has its own form
            if (keepPass)
            {
                memcpy(c->pass, keep.pass, sizeof(c->pass));
            }
            memset(kp->pass, 0, sizeof(kp->pass));
            memset(kp->secret, 0, sizeof(kp->secret));
            for (auto &h : kp->headers)
            {
                memset(h.value, 0, sizeof(h.value));
            }
        }
        bool applied = false;
        const char *e = NotifyTask::save(*c, &applied);
        memset(c->pass, 0, sizeof(c->pass));
        memset(c->secret, 0, sizeof(c->secret));
        memset(form->pass, 0, sizeof(form->pass));
        memset(form->secret, 0, sizeof(form->secret));
        for (size_t i = 0; i < Notify::HEADERS_MAX; i++)
        {
            memset(c->headers[i].value, 0, sizeof(c->headers[i].value));
            memset(form->headers[i].value, 0, sizeof(form->headers[i].value));
        }
        j.ok = e == nullptr;
        j.back = "/notify";
        j.title = j.ok ? "Saved" : "Not saved";
        j.message = j.ok ? String(webhook ? "The webhook settings were saved." : "The e-mail settings were saved.") +
                               (applied ? "" : " Low memory: they apply after a restart.")
                         : String(e);
        j.refreshS = j.ok ? 2 : 0;
    };
    return job;
}

void WebPortal::handleNotifyWebhook(AsyncWebServerRequest *request)
{
    std::shared_ptr<Notify::Config> f(new (std::nothrow) Notify::Config);
    if (!f)
    {
        request->send(503, "text/plain", "Low memory, try again");
        return;
    }
    bool ok = true;
    f->whEnabled = request->hasParam("en", true);
    ok = formCopy(request, "url", f->url, sizeof(f->url)) && ok;
    ok = formCopy(request, "secret", f->secret, sizeof(f->secret)) && ok;
    f->whEvents = formEvents(request, 'w');
    const uint32_t hb = formU32(request, "hb", ok);
    if (!ok || hb > Notify::HEARTBEAT_MAX_MIN)
    {
        formError(request, "Not saved", "A field is too long (URL at most 160, secret at most 64 characters), or the heartbeat is not 0-1440 minutes.", "/notify");
        return;
    }
    f->heartbeatMin = (uint16_t)hb;
    if (!formTls(request, "w", f->whTls))
    {
        formError(request, "Not saved", "Unknown TLS verification, or the fingerprint is not 32 bytes of hex "
                                        "(colons optional).", "/notify");
        return;
    }
    for (size_t i = 0; i < Notify::HEADERS_MAX; i++)
    {
        char n[8], v[8];
        snprintf(n, sizeof(n), "hn%u", (unsigned)i);
        snprintf(v, sizeof(v), "hv%u", (unsigned)i);
        if (!formCopy(request, n, f->headers[i].name, sizeof(f->headers[i].name)) ||
            !formCopy(request, v, f->headers[i].value, sizeof(f->headers[i].value)))
        {
            formError(request, "Not saved", "A header name is longer than 32 or a value longer than 128 characters.",
                      "/notify");
            return;
        }
    }
    sendJob(request, notifyJob(f, true, f->secret[0] == '\0', true));
}

void WebPortal::handleNotifySmtp(AsyncWebServerRequest *request)
{
    std::shared_ptr<Notify::Config> f(new (std::nothrow) Notify::Config);
    if (!f)
    {
        request->send(503, "text/plain", "Low memory, try again");
        return;
    }
    bool ok = true;
    f->smtpEnabled = request->hasParam("en", true);
    ok = formCopy(request, "host", f->host, sizeof(f->host)) && ok;
    ok = formCopy(request, "ehlo", f->ehlo, sizeof(f->ehlo)) && ok;
    ok = formCopy(request, "from", f->from, sizeof(f->from)) && ok;
    ok = formCopy(request, "user", f->user, sizeof(f->user)) && ok;
    ok = formCopy(request, "pass", f->pass, sizeof(f->pass)) && ok;
    ok = formCopy(request, "subj", f->subject, sizeof(f->subject)) && ok;
    ok = Notify::parseRecipients(param(request, "to").c_str(), f->rcpt) && ok;
    const uint32_t port = formU32(request, "port", ok), rate = formU32(request, "rate", ok);
    if (!ok || port == 0 || port > 65535 || rate > Notify::RATE_MAX)
    {
        formError(request, "Not saved", "A field is too long, more than 4 recipients, the port is not 1-65535, or more than 1000 mails per hour.", "/notify");
        return;
    }
    f->port = (uint16_t)port;
    f->ratePerHour = (uint16_t)rate;
    f->smtpEvents = formEvents(request, 'm');
    f->includeText = request->hasParam("txt", true);
    f->fullNumber = request->hasParam("full", true);
    f->authPlain = request->hasParam("ap", true);
    const String sec = param(request, "sec");
    f->smtpSec = (uint8_t)(sec == "plain" ? Notify::SmtpSecurity::Plain
                           : sec == "smtps" ? Notify::SmtpSecurity::Smtps
                                            : Notify::SmtpSecurity::StartTls);
    if ((sec.length() && sec != "plain" && sec != "smtps" && sec != "starttls") || !formTls(request, "m", f->smtpTls))
    {
        formError(request, "Not saved", "Unknown security / TLS verification, or the fingerprint is not 32 bytes of "
                                        "hex (colons optional).", "/notify");
        return;
    }
    const bool clear = request->hasParam("clr", true);
    sendJob(request, notifyJob(f, false, true, !clear && f->pass[0] == '\0'));
}

void WebPortal::handleNotifySecret(AsyncWebServerRequest *request)
{
    auto job = std::make_shared<LoopJob>();
    job->work = [](LoopJob &j) {
        std::unique_ptr<Notify::Config> c(new (std::nothrow) Notify::Config);
        char secret[48];
        j.back = "/notify";
        if (!c || !NotifyTask::newSecret(secret, sizeof(secret)))
        {
            j.title = "Not saved";
            j.message = "No secret could be made (memory / random generator)";
            return;
        }
        NotifyTask::settings(*c);
        memcpy(c->secret, secret, sizeof(secret));
        const char *e = NotifyTask::save(*c);
        memset(c->secret, 0, sizeof(c->secret));
        memset(c->pass, 0, sizeof(c->pass));
        j.ok = e == nullptr;
        j.title = j.ok ? "New webhook secret" : "Not saved";
        j.message = j.ok ? String("The new secret signs every request from now on.") : String(e);
        if (j.ok)
        {
            j.extraHtml = Pages::secretHtml(secret);
        }
        memset(secret, 0, sizeof(secret));
    };
    sendJob(request, job);
}

void WebPortal::handleNotifyTest(AsyncWebServerRequest *request)
{
    bool ok = true;
    const uint32_t ch = formU32(request, "ch", ok);
    if (!ok || ch >= Notify::CHANNELS || !NotifyTask::requestTest((uint8_t)ch))
    {
        formError(request, "No test", "Unknown channel.", "/notify");
        return;
    }
    page(request, 200,
             Pages::notice(ch ? "Test e-mail" : "Test event",
                           "Sending it now - the result shows on the Notifications page (\"Last test\").", "/notify", 4));
}

void WebPortal::handleNotifyCa(AsyncWebServerRequest *request)
{
    bool ok = true;
    const uint32_t ch = formU32(request, "ch", ok);
    const bool clear = request->hasParam("clear", true);
    // the browser sends the textarea's line ends as CR LF: the limit is
    // meant for the file the admin has (LF line ends)
    std::shared_ptr<String> pem = std::make_shared<String>(param(request, "pem"));
    pem->replace("\r", "");
    if (!ok || ch >= Notify::CHANNELS || (!clear && pem->length() > Notify::CA_PEM_MAX))
    {
        formError(request, "Not saved", "Unknown channel, or the CA file is larger than 4096 bytes.", "/notify");
        return;
    }
    auto job = std::make_shared<LoopJob>();
    job->work = [pem, ch, clear](LoopJob &j) {
        const char *e = clear ? NotifyTask::clearCa((uint8_t)ch) : NotifyTask::saveCa((uint8_t)ch, pem->c_str(), pem->length());
        j.ok = e == nullptr;
        j.back = "/notify";
        j.title = j.ok ? "Saved" : "Not saved";
        j.message = j.ok ? String(clear ? "The CA certificate was removed." : "The CA certificate was stored.") : String(e);
        j.refreshS = j.ok ? 2 : 0;
    };
    sendJob(request, job);
}

// --- diagnostics -------------------------------------------------------------------------

static void printStack(AsyncResponseStream *res, const char *json, const char *task, bool &first)
{
    TaskHandle_t h = xTaskGetHandle(task);
    res->printf("%s\"%s\":", first ? "" : ",", json);
    first = false;
    if (h)
    {
        res->print((unsigned long)uxTaskGetStackHighWaterMark(h));
    }
    else
    {
        res->print("null");
    }
}

void WebPortal::handleDiagHeap(AsyncWebServerRequest *request)
{
    heavyExpire();
    const HeapGuard::Heap heap = HeapGuard::usable();
    const HeapGuard::Heap tls = HeapGuard::tlsHeap();
    AsyncResponseStream *res = request->beginResponseStream("application/json");
    res->addHeader("Cache-Control", "no-store");
    // *8bit = MALLOC_CAP_8BIT (what malloc, String and lwIP use; the web
    // guards), *Internal = MALLOC_CAP_INTERNAL (incl. ~33 kB of 32-bit-only
    // IRAM malloc never gets), tls = internal 8-bit (mbedTLS)
    res->printf("{\"uptimeMs\":%lu,\"free8bit\":%lu,\"largest8bit\":%lu,\"min8bit\":%lu,\"freeInternal\":%lu,"
                "\"largestInternal\":%lu,",
                (unsigned long)millis(), (unsigned long)heap.free, (unsigned long)heap.largest,
                (unsigned long)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT), (unsigned long)ESP.getFreeHeap(),
                (unsigned long)ESP.getMaxAllocHeap());
    res->printf("\"tls\":{\"free\":%lu,\"largest\":%lu,\"fits\":%s,\"allocRefused\":%lu},",
                (unsigned long)tls.free, (unsigned long)tls.largest, HeapGuard::tlsFits(tls) ? "true" : "false",
                (unsigned long)TlsClient::allocRefused());
    // Unused stack (bytes) of the tasks, the lowest so far
    res->print("\"stackFree\":{");
    bool first = true;
    res->printf("\"loop\":%lu", (unsigned long)uxTaskGetStackHighWaterMark(xTaskGetHandle("loopTask")));
    first = false;
    res->printf(",\"async_tcp\":%lu", (unsigned long)uxTaskGetStackHighWaterMark(nullptr)); // this task
    printStack(res, "tcpip", "tiT", first);
    printStack(res, "arduino_events", "arduino_events", first);
    printStack(res, "esp_timer", "esp_timer", first);
    printStack(res, "sys_evt", "sys_evt", first);
    printStack(res, "eth_rx", "emac_rx", first);
    printStack(res, "ipc0", "ipc0", first);
    printStack(res, "ipc1", "ipc1", first);
    printStack(res, "modem", "modem", first);
    printStack(res, "store", "store", first);
    printStack(res, "ethfix", "ethfix", first);
    printStack(res, "notify", "notify", first);
    res->print("},");
    res->printf("\"tasks\":%lu,\"fsRefreshMaxMs\":%lu,", (unsigned long)uxTaskGetNumberOfTasks(),
                (unsigned long)FileSystem::refreshMaxMs());
    res->printf("\"flashPermit\":{\"writerWaits\":%lu,\"writerTimeouts\":%lu,\"sectionsClosed\":%lu,"
                "\"longestSectionMs\":%lu,\"quiesced\":%s,\"quiescePeriods\":%lu,\"unpermittedChunks\":%lu},",
                (unsigned long)FlashPermit::writerWaits(), (unsigned long)FlashPermit::writerTimeouts(),
                (unsigned long)FlashPermit::writeSectionsClosed(), (unsigned long)FlashPermit::longestSectionMs(),
                FlashPermit::quiesced() ? "true" : "false", (unsigned long)FlashPermit::quiesceCount(),
                (unsigned long)FlashPermit::unpermittedChunks());
    res->printf("\"web\":{\"heavyActive\":%u,\"heavyMax\":%u,\"refusedBusy\":%lu,\"refusedLow\":%lu,"
                "\"heavyExpired\":%lu,\"jobsRefused\":%lu,\"acceptRefused\":%lu,\"recvDeferred\":%lu,"
                "\"receiveDropped\":%lu,\"queueOverflow\":%lu,\"queueOverflowHigh\":%lu,\"eventLost\":%lu,"
                "\"formRefused\":%lu,\"oomRefused\":%lu,\"streaming\":%lu,\"loopMaxGapMs\":%lu,"
                "\"rateRefused\":%lu,\"rateRefusedIp\":%lu,\"asyncYields\":%lu,\"streamingUnderflows\":%lu},",
                heavyActive.load(), (unsigned)WEB_HEAVY_RESPONSES_MAX, (unsigned long)heavyRefusedBusy.load(),
                (unsigned long)heavyRefusedLow.load(), (unsigned long)heavyExpired.load(),
                (unsigned long)LoopJobs::refused(), (unsigned long)gwAcceptRefused.load(),
                (unsigned long)gwRecvDeferred.load(), (unsigned long)gwReceiveDropped.load(),
                (unsigned long)gwQueueOverflow.load(), (unsigned long)gwQueueOverflowHigh.load(),
                (unsigned long)gwEventLost.load(), (unsigned long)formRefused.load(),
                (unsigned long)oomRefused.load(), (unsigned long)HeapGuard::streaming().load(),
                (unsigned long)gwLoopMaxGapMs, (unsigned long)acceptGate.refusedGlobal.load(),
                (unsigned long)acceptGate.refusedIp.load(), (unsigned long)gwAsyncYields.load(),
                (unsigned long)HeapGuard::streamingUnderflows().load());
    uint32_t goneC = 0, goneD = 0;
    ApiServer::goneCounts(goneC, goneD);
    res->printf("\"api\":{\"goneCancelled\":%lu,\"goneDropped\":%lu},", (unsigned long)goneC, (unsigned long)goneD);
    const Liveness::Status live = Liveness::status();
    res->printf("\"liveness\":{\"tcpipAgeMs\":%lu,\"tcpipMaxAgeMs\":%lu,\"tcpipBusyPosts\":%lu},",
                (unsigned long)live.tcpipAgeMs, (unsigned long)live.tcpipMaxAgeMs, (unsigned long)live.tcpipBusyPosts);
    res->print("\"update\":");
    GatewayOta::printDiagJson(*res);
    res->printf(",\"storage\":{\"mounted\":%s},", FileSystem::mounted() ? "true" : "false");
    // M7 soak: why the board last started, the write sections open now
    res->printf("\"boot\":{\"reason\":\"%s\",\"resetReason\":%d,", resetReasonText().c_str(),
                (int)esp_reset_reason());
#if defined(SMSGW_BENCH_TESTS)
    res->printf("\"count\":%lu,", (unsigned long)benchBoots);
#endif
    res->printf("\"writeSectionsOpen\":%lu,\"power\":\"%s\"},", (unsigned long)FlashPermit::writeSectionsOpen(),
                powerSource ? powerSource->getName() : "");
    res->printf("\"apStations\":%u,\"apStationsMax\":%u,", uplink->apStations(), uplink->apStationsMax());
    // M7: the Ethernet recovery (Network/EthRecovery.h) and the last PHY register reading
    const Uplink::EthDiag ed = uplink->ethDiag();
    res->printf("\"eth\":{\"state\":\"%s\",\"phyResets\":%lu,\"resetsDone\":%lu,\"resetsFailed\":%lu,"
                "\"linkLosses\":%lu,\"rxFrames\":%lu,\"rxOwn\":%lu,\"rxCtl\":%lu,\"gatewayResolved\":%s,\"phyAgeMs\":%lu,\"fixStackFree\":%lu,"
                "\"phy\":{\"bmcr\":\"%04x\",\"bmsr\":\"%04x\",\"anar\":\"%04x\",\"anlpar\":\"%04x\","
                "\"aner\":\"%04x\",\"r11\":\"%04x\",\"r12\":\"%04x\",\"r1b\":\"%04x\",\"r1f\":\"%04x\"}},",
                ed.state, (unsigned long)ed.phyResets, (unsigned long)ed.resetsDone, (unsigned long)ed.resetsFailed,
                (unsigned long)ed.linkLosses, (unsigned long)ed.rxFrames, (unsigned long)ed.rxOwn,
                (unsigned long)ed.rxCtl,
                ed.gatewayResolved ? "true" : "false",
                (unsigned long)ed.phyAgeMs, (unsigned long)ed.fixStackFree, ed.phy[0], ed.phy[1], ed.phy[2],
                ed.phy[3], ed.phy[4], ed.phy[5], ed.phy[6], ed.phy[7], ed.phy[8]);
    res->printf("\"wifiDriver\":%s,\"ap\":%s,\"ethLink\":%s,\"uplink\":\"%s\",\"modem\":\"%s\"}",
                uplink->wifiDriverRunning() ? "true" : "false", uplink->isApActive() ? "true" : "false",
                uplink->ethernetLinkUp() ? "true" : "false", uplink->getActiveName(),
                Modem::stateName(Modem::status().state));
    request->send(res);
}

// The modem task's state and counters (Modem/ModemTask.h)
void WebPortal::handleDiagModem(AsyncWebServerRequest *request)
{
    const Modem::Status m = Modem::status();
    const Modem::Counters c = Modem::counters();
    AsyncResponseStream *res = request->beginResponseStream("application/json");
    res->addHeader("Cache-Control", "no-store");
    String e;
    HtmlEscape::appendJson(e, m.lastError);
    String op;
    HtmlEscape::appendJson(op, m.op);
    String sim;
    HtmlEscape::appendJson(sim, m.sim);
    res->printf("{\"uptimeMs\":%lu,\"state\":\"%s\",\"stateForMs\":%lu,\"lastError\":\"%s\",\"sim\":\"%s\","
                "\"regStat\":%d,\"operator\":\"%s\",\"csq\":%d,\"dbm\":%d,\"meUsed\":%d,\"meTotal\":%d,"
                "\"smUsed\":%d,\"smTotal\":%d,\"smscKnown\":%s,\"smscOk\":%s,\"sendReady\":%s,\"quiesced\":%s,\"timeSource\":\"%s\",",
                (unsigned long)millis(), Modem::stateName(m.state), (unsigned long)(millis() - m.stateSinceMs),
                e.c_str(), sim.c_str(), m.regStat, op.c_str(), m.csq, m.dbm, m.meUsed, m.meTotal, m.smUsed, m.smTotal,
                m.smscKnown ? "true" : "false", m.smscOk ? "true" : "false", m.sendReady ? "true" : "false", m.quiesced ? "true" : "false",
                m.timeSource == Modem::TimeSource::Ntp       ? "ntp"
                : m.timeSource == Modem::TimeSource::Network ? "network"
                                                             : "none");
    String model, rev;
    HtmlEscape::appendJson(model, m.model);
    HtmlEscape::appendJson(rev, m.revision);
    String dmg;
    HtmlEscape::appendJson(dmg, m.damaged);
    res->printf("\"model\":\"%s\",\"revision\":\"%s\",\"damaged\":\"%s\",", model.c_str(), rev.c_str(),
                dmg.c_str());
    res->printf("\"counters\":{\"commands\":%lu,\"timeouts\":%lu,\"urcs\":%lu,\"parseErrors\":%lu,"
                "\"uartFifoOverflows\":%lu,\"uartBufferFull\":%lu,\"uartFrameErrors\":%lu,\"resyncs\":%lu,"
                "\"resyncDrops\":%lu,\"uartEventQueueFull\":%lu,\"timeoutResyncs\":%lu,\"storageMismatch\":%lu,"
                "\"powerCycles\":%lu,\"unexpectedReboots\":%lu,\"permitWaits\":%lu,"
                "\"permitTimeouts\":%lu,\"permitLongestHoldMs\":%lu,",
                (unsigned long)c.commands, (unsigned long)c.timeouts, (unsigned long)c.urcs,
                (unsigned long)c.parseErrors, (unsigned long)c.uartFifoOverflows, (unsigned long)c.uartBufferFull,
                (unsigned long)c.uartFrameErrors, (unsigned long)c.resyncs, (unsigned long)c.resyncDrops,
                (unsigned long)c.uartEventQueueFull, (unsigned long)c.timeoutResyncs, (unsigned long)c.storageMismatch,
                (unsigned long)c.powerCycles, (unsigned long)c.unexpectedReboots, (unsigned long)c.permitWaits,
                (unsigned long)c.permitTimeouts, (unsigned long)c.permitLongestHoldMs);
    res->printf("\"malformedRecords\":%lu,\"scansMe\":%lu,\"scansSm\":%lu,\"lastScanMs\":%lu,\"longestScanMs\":%lu,\"lastScanRecords\":%lu,"
                "\"pdusDecoded\":%lu,\"pdusFailed\":%lu,\"pdusReread\":%lu,\"delivered\":%lu,\"sinkRefused\":%lu,"
                "\"deleted\":%lu,\"seenEvicted\":%lu,\"callsRejected\":%lu,",
                (unsigned long)c.malformedRecords, (unsigned long)c.scansMe, (unsigned long)c.scansSm, (unsigned long)c.lastScanMs,
                (unsigned long)c.longestScanMs, (unsigned long)c.lastScanRecords, (unsigned long)c.pdusDecoded,
                (unsigned long)c.pdusFailed, (unsigned long)c.pdusReread, (unsigned long)c.delivered,
                (unsigned long)c.sinkRefused, (unsigned long)c.deleted, (unsigned long)c.seenEvicted,
                (unsigned long)c.callsRejected);
    uint32_t phaseSince = 0, cmgsParts = 0;
    const Modem::CmgsPhase phase = Modem::cmgsPhase(phaseSince, cmgsParts);
    res->printf("\"smsUrcs\":%lu,", (unsigned long)c.smsUrcs);
    res->printf("\"cmgs\":{\"phase\":\"%s\",\"forMs\":%lu,\"parts\":%lu},", Modem::cmgsPhaseName(phase),
                phase == Modem::CmgsPhase::Idle ? 0UL : (unsigned long)(millis() - phaseSince),
                (unsigned long)cmgsParts);
    res->printf("\"cmgsSent\":%lu,\"cmgsNotSent\":%lu,\"cmgsAmbiguous\":%lu,\"lastCmsError\":%d,"
                "\"lastCmsAgoMs\":%lu,\"rxHighWater\":%lu,\"stackFree\":%lu}}",
                (unsigned long)c.cmgsSent, (unsigned long)c.cmgsNotSent, (unsigned long)c.cmgsAmbiguous,
                c.lastCmsError, c.lastCmsError >= 0 ? (unsigned long)(millis() - c.lastCmsAtMs) : 0UL,
                (unsigned long)c.rxHighWater, (unsigned long)Modem::stackFree());
    request->send(res);
}

// The store's diagnostics through a read job (Web/ApiServer.h: paused,
// answered by the loop task with the job's own status)
void WebPortal::handleDiagStore(AsyncWebServerRequest *request)
{
    StoreTask::ReadParams p;
    p.kind = StoreTask::Read::Diag;
    ApiServer::sendRead(request, p);
}

#if defined(SMSGW_BENCH_TESTS)
static uint32_t paramU32(AsyncWebServerRequest *request, const char *name, uint32_t def, bool post = false)
{
    const AsyncWebParameter *p = request->getParam(name, post);
    return p ? (uint32_t)strtoul(p->value().c_str(), nullptr, 10) : def;
}

// Answers with a function job's result once the StoreTask ran it
static void sendStoreJob(AsyncWebServerRequest *request, const std::shared_ptr<StoreTask::Job> &job)
{
    if (!StoreTask::submit(job))
    {
        request->send(503, "text/plain", "store busy");
        return;
    }
    auto started = std::make_shared<bool>(false);
    AsyncWebServerResponse *r = request->beginChunkedResponse(
        "application/json", [job, started](uint8_t *buffer, size_t maxLen, size_t index) -> size_t {
            if (!job->done.load())
            {
                if (!*started)
                {
                    *started = true; // headers out first (see sendRead)
                    buffer[0] = ' ';
                    return 1;
                }
                return RESPONSE_TRY_AGAIN;
            }
            const String &b = job->result;
            const size_t at = index - (*started ? 1 : 0);
            if (at >= b.length())
            {
                return 0;
            }
            const size_t n = std::min(maxLen, b.length() - at);
            memcpy(buffer, b.c_str() + at, n);
            return n;
        });
    r->addHeader("Cache-Control", "no-store");
    request->send(r);
}

// Bench only: synthetic received records straight into the store (no
// modem, no SMS). kind = single (chars, count), multi (parts, count),
// report (mr, status, to)
void WebPortal::handleBenchInject(AsyncWebServerRequest *request)
{
    const String kind = param(request, "kind");
    const uint32_t count = std::min<uint32_t>(paramU32(request, "count", 1, true), 500);
    const uint32_t chars = paramU32(request, "chars", 120, true);
    const uint32_t parts = std::min<uint32_t>(std::max<uint32_t>(paramU32(request, "parts", 3, true), 2), 12);
    const uint32_t mr = paramU32(request, "mr", 0, true);
    const uint32_t status = paramU32(request, "status", 0, true);
    const String to = param(request, "to");
    const String text = param(request, "text"); // kind=text / alnum: UTF-8 (M5 bench)
    const String sender = param(request, "sender"); // kind=alnum: the alphanumeric sender (M6 bench)
    const String tpdu = param(request, "tpdu");     // kind=raw: one TPDU as hex (M6 bench: hostile content)
    auto job = std::make_shared<StoreTask::Job>();
    job->work = [kind, count, chars, parts, mr, status, to, text, sender, tpdu](
                    StoreTask::Job &j, Store::MessageStore &s, const Store::Clock &c) {
        static uint32_t serial = esp_random() & 0xFFFFF;
        uint8_t t[Pdu::MAX_TPDU];
        uint32_t stored = 0, dup = 0, failed = 0, maxMs = 0, sumMs = 0, ops = 0, slow = 0;
        auto put = [&](size_t n) {
            const uint32_t t0 = millis();
            const Store::MessageStore::InResult r = s.storeInbound(t, n, 0, c);
            const uint32_t dt = millis() - t0;
            maxMs = dt > maxMs ? dt : maxMs;
            sumMs += dt;
            ops++;
            slow += dt >= 300; // M5: the allocator walks (LittleFS lookahead)
            (r == Store::MessageStore::InResult::Duplicate ? dup
             : r == Store::MessageStore::InResult::IoError  ? failed
                                                            : stored)++;
        };
        for (uint32_t i = 0; i < count; i++)
        {
            serial++;
            if (kind == "report")
            {
                put(Synthetic::statusReport(t, sizeof(t), (uint8_t)mr, to.length() ? to.c_str() : FAKE_NUMBER,
                                            (uint8_t)status, serial));
            }
            else if (kind == "raw")
            {
                // Any TPDU (the store keeps what the modem would deliver)
                size_t n = 0;
                for (size_t k = 0; k + 1 < tpdu.length() && n < sizeof(t); k += 2)
                {
                    char h[3] = {tpdu[k], tpdu[k + 1], 0};
                    t[n++] = (uint8_t)strtoul(h, nullptr, 16);
                }
                if (n)
                {
                    put(n);
                }
            }
            else if (kind == "text" || kind == "alnum")
            {
                // UTF-8 text -> UTF-16 units (one UCS-2 part, at most 70 units)
                uint16_t u[70];
                size_t n = 0;
                const unsigned char *q = (const unsigned char *)text.c_str();
                while (*q && n < 70)
                {
                    uint32_t cp = *q++;
                    int more = cp >= 0xF0 ? 3 : cp >= 0xE0 ? 2 : cp >= 0xC0 ? 1 : 0;
                    cp &= more == 3 ? 0x07 : more == 2 ? 0x0F : more == 1 ? 0x1F : 0x7F;
                    while (more-- > 0 && (*q & 0xC0) == 0x80)
                    {
                        cp = cp << 6 | (*q++ & 0x3F);
                    }
                    if (cp >= 0x10000 && n + 2 <= 70)
                    {
                        cp -= 0x10000;
                        u[n++] = (uint16_t)(0xD800 | (cp >> 10));
                        u[n++] = (uint16_t)(0xDC00 | (cp & 0x3FF));
                    }
                    else if (cp < 0x10000)
                    {
                        u[n++] = (uint16_t)cp;
                    }
                }
                put(kind == "alnum" ? Synthetic::deliverAlnum(t, sizeof(t), sender.c_str(), serial, u, n)
                                    : Synthetic::deliverUcs2(t, sizeof(t), to.length() ? to.c_str() : "+420700000001",
                                                             serial, u, n));
            }
            else if (kind == "multi")
            {
                const uint8_t ref = (uint8_t)serial;
                for (uint32_t p = 1; p <= parts; p++)
                {
                    put(Synthetic::deliver(t, sizeof(t), "+420600000111", serial * 16 + p, 150, ref, (uint8_t)p,
                                           (uint8_t)parts));
                }
            }
            else
            {
                put(Synthetic::deliver(t, sizeof(t), "+420600000111", serial, chars));
            }
        }
        char b[200];
        snprintf(b, sizeof(b),
                 "{\"stored\":%lu,\"duplicates\":%lu,\"failed\":%lu,\"maxMs\":%lu,\"avgMs\":%lu,\"slow300\":%lu,"
                 "\"nextInId\":%lu}",
                 (unsigned long)stored, (unsigned long)dup, (unsigned long)failed, (unsigned long)maxMs,
                 (unsigned long)(ops ? sumMs / ops : 0), (unsigned long)slow, (unsigned long)s.nextInId());
        j.result = b;
    };
    sendStoreJob(request, job);
}

// On-device check of the store invariants (bench): in/ ids strictly
// growing, out/ ids unique, sidecars complete, no outbox message in out/,
// ob/ files = the outbox
static void verifyStore(StoreTask::Job &j, Store::MessageStore &s)
{
    using namespace Store;
    uint8_t *rec = s.scratch(); // readRecord() fills only the buffer it is given
    Fs &fs = s.fs();
    uint32_t inRecords = 0, inMessages = 0, outRecords = 0, problems = 0, lastIn = 0;
    String notes;
    auto problem = [&](const char *what, uint32_t a) {
        problems++;
        if (notes.length() < 300)
        {
            notes += String(notes.length() ? "; " : "") + what + " " + String((unsigned long)a);
        }
    };
    const uint32_t bitmapIds = s.nextOutId() + 1;
    std::unique_ptr<uint8_t[]> seen(new (std::nothrow) uint8_t[bitmapIds / 8 + 1]());
    if (!seen)
    {
        j.result = "{\"error\":\"no memory\"}";
        return;
    }
    for (int si = 0; si < 2; si++)
    {
        const Store::Stream st = (Store::Stream)si;
        for (SegSum *sum = s.segments().after(st, 0); sum; sum = s.segments().after(st, sum->seg))
        {
            char p[40];
            MessageStore::segPath(p, sizeof(p), st, sum->seg);
            const long size = fs.size(p);
            uint32_t off = 0, records = 0;
            while (size > 0 && off < (uint32_t)size)
            {
                uint32_t next = 0;
                const size_t len = s.readRecord(st, sum->seg, off, rec, next);
                if (!len)
                {
                    problem("bad record in segment", sum->seg);
                    break;
                }
                if (st == Store::Stream::In)
                {
                    InView v;
                    if (parseIn(rec + REC_HEADER, len, v) && v.id)
                    {
                        if (v.id <= lastIn)
                        {
                            problem("in id not growing", v.id);
                        }
                        lastIn = v.id;
                        inMessages++;
                    }
                    inRecords++;
                }
                else
                {
                    OutView v;
                    if (parseOut(rec + REC_HEADER, len, v))
                    {
                        if (v.id < bitmapIds && (seen[v.id / 8] >> (v.id % 8)) & 1)
                        {
                            problem("out id twice", v.id);
                        }
                        if (v.id < bitmapIds)
                        {
                            seen[v.id / 8] |= (uint8_t)(1 << (v.id % 8));
                        }
                        if (s.outbox().find(v.id))
                        {
                            problem("archived and in the outbox", v.id);
                        }
                    }
                    outRecords++;
                }
                records++;
                off = next;
            }
            if (st == Store::Stream::Out && s.sidecarCount(sum->seg) != records)
            {
                problem("sidecar count off in segment", sum->seg);
            }
        }
    }
    struct L
    {
        const Store::MessageStore *s;
        uint32_t files, orphans;
    } l{&s, 0, 0};
    fs.list(
        "/ms/ob",
        [](void *ctx, const char *name, long) {
            L &x = *(L *)ctx;
            x.files++;
            if (!x.s->outbox().find((uint32_t)strtoul(name, nullptr, 10)))
            {
                x.orphans++;
            }
        },
        &l);
    if (l.orphans || l.files != s.outbox().count())
    {
        problem("ob/ files vs outbox", l.files);
    }
    char b[256];
    snprintf(b, sizeof(b),
             "{\"problems\":%lu,\"inRecords\":%lu,\"inMessages\":%lu,\"outRecords\":%lu,\"outbox\":%u,\"obFiles\":%lu,"
             "\"reasm\":%u,\"notes\":\"",
             (unsigned long)problems, (unsigned long)inRecords, (unsigned long)inMessages, (unsigned long)outRecords,
             (unsigned)s.outbox().count(), (unsigned long)l.files, (unsigned)s.reasm().count());
    j.result = b;
    HtmlEscape::appendJson(j.result, notes.c_str());
    j.result += "\"}";
}

// Create / delete latency in a directory with 150 files (design 4.4: M3 measures it)
static void dirBench(StoreTask::Job &j, Store::MessageStore &s)
{
    Store::Fs &fs = s.fs();
    fs.mkdir("/ms/bench");
    uint8_t data[200];
    memset(data, 0x5A, sizeof(data));
    uint32_t cMax = 0, cSum = 0, dMax = 0, dSum = 0, fails = 0;
    char p[40];
    for (int i = 0; i < 150; i++)
    {
        snprintf(p, sizeof(p), "/ms/bench/%d", i);
        const uint32_t t0 = millis();
        fails += !fs.create(p, data, sizeof(data));
        const uint32_t dt = millis() - t0;
        cMax = dt > cMax ? dt : cMax;
        cSum += dt;
    }
    // One more create / delete with 150 files present
    const uint32_t t1 = millis();
    fails += !fs.create("/ms/bench/x", data, sizeof(data));
    const uint32_t c151 = millis() - t1;
    const uint32_t t2 = millis();
    fails += !fs.remove("/ms/bench/x");
    const uint32_t d151 = millis() - t2;
    for (int i = 0; i < 150; i++)
    {
        snprintf(p, sizeof(p), "/ms/bench/%d", i);
        const uint32_t t0 = millis();
        fails += !fs.remove(p);
        const uint32_t dt = millis() - t0;
        dMax = dt > dMax ? dt : dMax;
        dSum += dt;
    }
    char b[220];
    snprintf(b, sizeof(b),
             "{\"createAvgMs\":%lu,\"createMaxMs\":%lu,\"create151Ms\":%lu,\"delete151Ms\":%lu,\"deleteAvgMs\":%lu,"
             "\"deleteMaxMs\":%lu,\"fails\":%lu}",
             (unsigned long)(cSum / 150), (unsigned long)cMax, (unsigned long)c151, (unsigned long)d151,
             (unsigned long)(dSum / 150), (unsigned long)dMax, (unsigned long)fails);
    j.result = b;
}

// Bench only: action = wipe | checkpoint | quota (in, out blocks, segment bytes) | fault
// (point, n) | hold (1 / 0: pause the real sending) | fakesend (mr,
// result = sent / retry / permanent / ambiguous: the next part's result
// without the modem; sending must be held) | verify | dirbench | ack
// (ids=1,2,3)
void WebPortal::handleBenchStore(AsyncWebServerRequest *request)
{
    const String action = param(request, "action");
    if (action == "fault")
    {
        const String point = param(request, "point");
        if (!StoreTask::armFault(point.c_str(), (int)paramU32(request, "n", 1, true)))
        {
            request->send(400, "text/plain", "unknown fault point");
            return;
        }
        logger.warning("BENCH: fault point " + point + " armed");
        request->send(202, "text/plain", "");
        return;
    }
    if (action == "hold")
    {
        StoreTask::holdSends(param(request, "on") == "1");
        request->send(202, "text/plain", "");
        return;
    }
    if (action == "hog")
    {
        // Leaves about `left` bytes of the 8-bit heap free for `s` seconds
        // (largest blocks first), freed by the loop task
        const uint32_t left = paramU32(request, "left", 20000, true);
        const uint32_t secs = std::min<uint32_t>(paramU32(request, "s", 10, true), 120);
        if (benchHogSet)
        {
            request->send(409, "text/plain", "memory already held");
            return;
        }
        size_t held = 0;
        for (auto &b : benchHog)
        {
            const HeapGuard::Heap h = HeapGuard::usable();
            if (h.free <= left + 1024 || h.largest < 1024)
            {
                break;
            }
            const size_t block = std::min<size_t>(h.free - left, h.largest - 64);
            b = malloc(block);
            if (!b)
            {
                break;
            }
            held += block;
        }
        benchHogUntil = millis() + secs * 1000;
        benchHogSet = held > 0;
        char t[80];
        snprintf(t, sizeof(t), "{\"held\":%u,\"free\":%u}", (unsigned)held, (unsigned)HeapGuard::usable().free);
        request->send(200, "application/json", t);
        return;
    }
    auto job = std::make_shared<StoreTask::Job>();
    const uint32_t inB = paramU32(request, "in", 492, true), outB = paramU32(request, "out", 404, true);
    const uint32_t segB = paramU32(request, "segment", Store::SEGMENT_MAX, true);
    const uint32_t mr = paramU32(request, "mr", 0, true);
    const String result = param(request, "result");
    const String ids = param(request, "ids");
    if (action == "wipe")
    {
        job->work = [](StoreTask::Job &j, Store::MessageStore &s, const Store::Clock &c) {
            const uint64_t id = ((uint64_t)esp_random() << 32) | esp_random();
            j.result = s.wipe(c, id ? id : 1) ? "{\"ok\":true}" : "{\"ok\":false}";
        };
        logger.warning("BENCH: wiping the message store");
    }
    else if (action == "checkpoint")
    {
        job->work = [](StoreTask::Job &j, Store::MessageStore &s, const Store::Clock &) {
            const uint32_t t0 = millis();
            const bool ok = s.checkpoint();
            j.result = String("{\"ok\":") + (ok ? "true" : "false") + ",\"ms\":" + String(millis() - t0) + "}";
        };
    }
    else if (action == "quota")
    {
        job->work = [inB, outB, segB](StoreTask::Job &j, Store::MessageStore &s, const Store::Clock &) {
            Store::Quota q = s.quota();
            q.inBlocks = inB;
            q.outBlocks = outB;
            q.segmentBytes = segB < 4096 ? 4096 : segB;
            s.setQuota(q);
            j.result = "{\"ok\":true}";
        };
    }
    else if (action == "fakesend")
    {
        job->work = [mr, result](StoreTask::Job &j, Store::MessageStore &s, const Store::Clock &c) {
            if (!StoreTask::view().sendsHeld)
            {
                j.result = "{\"error\":\"hold the real sending first (action=hold on=1)\"}";
                return;
            }
            PduSubmit::Part part;
            uint32_t id;
            uint8_t idx;
            if (!s.beginSend(c, part, id, idx))
            {
                j.result = "{\"error\":\"nothing to send\"}";
                return;
            }
            Store::SendOutcome o;
            o.attempted = true;
            o.result = result == "retry"       ? CmsClass::Result::NotSentRetry
                       : result == "permanent" ? CmsClass::Result::NotSentPermanent
                       : result == "ambiguous" ? CmsClass::Result::Ambiguous
                                               : CmsClass::Result::Sent;
            o.cms = result == "retry" ? 41 : result == "permanent" ? 21 : -1;
            o.mr = (int)mr;
            s.sendResult(id, idx, o, Store::Clock{c.epoch, c.uptimeS});
            j.result = String("{\"id\":") + String((unsigned long)id) + ",\"part\":" + String(idx + 1) + "}";
        };
    }
    else if (action == "fakeburst")
    {
        // count messages to the test phone queued and "sent" with fake
        // results (never the modem; sending must be held): the outbound
        // write sequences for the fault tests, quickly
        const uint32_t count = std::min<uint32_t>(paramU32(request, "count", 10, true), 100);
        const bool report = param(request, "report") == "1";
        const uint32_t chars = std::min<uint32_t>(paramU32(request, "chars", 10, true), 1530);
        job->work = [count, report, chars](StoreTask::Job &j, Store::MessageStore &s, const Store::Clock &c) {
            if (!StoreTask::view().sendsHeld)
            {
                j.result = "{\"error\":\"hold the real sending first (action=hold on=1)\"}";
                return;
            }
            static uint8_t mr = 0;
            std::unique_ptr<PduSubmit::Part[]> parts(new (std::nothrow) PduSubmit::Part[PduSubmit::MAX_PARTS]);
            std::unique_ptr<char[]> text(new (std::nothrow) char[chars + 1]);
            if (!parts || !text)
            {
                j.result = "{\"error\":\"no memory\"}";
                return;
            }
            for (uint32_t k = 0; k < chars; k++)
            {
                text[k] = (char)('a' + k % 26);
            }
            text[chars] = '\0';
            PduSubmit::Options o;
            o.to = FAKE_NUMBER;
            o.report = report;
            o.concatRef = (uint8_t)esp_random();
            PduSubmit::Plan plan;
            if (PduSubmit::encode(text.get(), chars, o, parts.get(), PduSubmit::MAX_PARTS, plan) != PduSubmit::Error::None)
            {
                j.result = "{\"error\":\"encode\"}";
                return;
            }
            uint32_t queued = 0, sent = 0;
            for (uint32_t i = 0; i < count; i++)
            {
                Store::MessageStore::NewMessage m;
                m.to = o.to;
                m.parts = parts.get();
                m.count = (uint8_t)plan.parts;
                m.report = report;
                m.ref = "fault";
                uint32_t id;
                if (s.enqueue(m, c, id) != Store::MessageStore::EnqResult::Ok)
                {
                    break;
                }
                queued++;
                for (size_t k = 0; k < plan.parts; k++)
                {
                    PduSubmit::Part p;
                    uint8_t idx;
                    uint32_t sid;
                    if (!s.beginSend(c, p, sid, idx))
                    {
                        break;
                    }
                    Store::SendOutcome so;
                    so.attempted = true;
                    so.result = CmsClass::Result::Sent;
                    so.mr = ++mr;
                    s.sendResult(sid, idx, so, c);
                    sent++;
                }
            }
            j.result = String("{\"queued\":") + String(queued) + ",\"sent\":" + String(sent) +
                       ",\"lastMr\":" + String(mr) + "}";
        };
    }
    else if (action == "verify")
    {
        job->work = [](StoreTask::Job &j, Store::MessageStore &s, const Store::Clock &) { verifyStore(j, s); };
    }
    else if (action == "dirbench")
    {
        job->work = [](StoreTask::Job &j, Store::MessageStore &s, const Store::Clock &) { dirBench(j, s); };
    }
    else if (action == "ack")
    {
        job->work = [ids](StoreTask::Job &j, Store::MessageStore &s, const Store::Clock &) {
            uint32_t list[50];
            size_t n = 0;
            const char *p = ids.c_str();
            while (*p && n < 50)
            {
                list[n++] = (uint32_t)strtoul(p, (char **)&p, 10);
                while (*p == ',' || *p == ' ')
                {
                    p++;
                }
            }
            uint32_t changed = 0;
            const bool ok = s.ack(list, n, changed);
            j.result = String("{\"ok\":") + (ok ? "true" : "false") + ",\"changed\":" + String(changed) + "}";
        };
    }
    else
    {
        request->send(400, "text/plain",
                      "action=wipe|checkpoint|quota|fault|hold|hog|fakesend|fakeburst|verify|dirbench|ack");
        return;
    }
    sendStoreJob(request, job);
}

// Bench only: fault injection. action=cut (supply cut without AT+CPOF: a
// dead modem), reboot (AT+CFUN=1,1: an unexpected modem reboot), scan (ME
// and SIM now), rawscan (the same without the flash permit), at (cmd=<one
// raw AT command>, the answer lines go to the log)
void WebPortal::handleBenchModem(AsyncWebServerRequest *request)
{
    const String action = param(request, "action");
    if (action == "cut")
    {
        Modem::benchCutPower();
    }
    else if (action == "reboot")
    {
        Modem::benchRebootModem();
    }
    else if (action == "scan")
    {
        Modem::benchScan(0);
    }
    else if (action == "holdcmgs")
    {
        // M7: the next part's CMGS held `prompt` s at the prompt / `result` s after its result
        Modem::benchHoldCmgs(paramU32(request, "prompt", 0, true), paramU32(request, "result", 0, true));
        logger.warning("BENCH: the next CMGS will be held (power cut test)");
    }
    else if (action == "rawscan")
    {
        Modem::benchScan(2); // the ME and SIM lists of this scan without the permit
    }
    else if (action == "at")
    {
        const String cmd = param(request, "cmd");
        String up = cmd;
        up.toUpperCase();
        // Never: blocking (CNUM, M0), dialling, SIM PIN / lock / password, deleting
        static const char *const BLOCKED[] = {"CNUM", "+CPIN", "+CLCK", "+CPWD", "+CMGD", "+CMGS", "+CMSS"};
        bool refused = !up.startsWith("AT") || up.startsWith("ATD") || cmd.length() > 60;
        for (const char *b : BLOCKED)
        {
            refused = refused || up.indexOf(b) >= 0;
        }
        if (refused)
        {
            request->send(400, "text/plain", "cmd=AT... (no CNUM, ATD, CPIN, CLCK, CPWD, CMGD, CMGS, CMSS)");
            return;
        }
        Modem::benchCommand(cmd.c_str());
    }
    else
    {
        request->send(400, "text/plain", "action=cut|reboot|scan|rawscan|at|holdcmgs");
        return;
    }
    request->send(202, "text/plain", "");
}
#endif

void WebPortal::handleNotFound(AsyncWebServerRequest *request)
{
    if (isSoftApClient(request))
    {
        // Captive portal: every probe (generate_204, hotspot-detect, ...)
        // goes to the gateway's own pages
        request->redirect("http://" + uplink->getApIP().toString() + "/");
        return;
    }
    request->send(404, "text/plain", "Not found");
}

// --- messages and the test SMS (M6) ----------------------------------------------------------

// A message page: the head, the StoreTask's page (a read job, design 2:
// rendered from the store into the render buffer, copied into an
// allocation of its own that HeapGuard admitted in the task) and the foot,
// streamed; the form token goes into the page's forms on the way. The job
// slot is released as soon as the page is taken (a slow client never holds
// it); a client that leaves earlier releases it with the response
static constexpr uint32_t READ_WAIT_MS = 10000;

static String messageNotice(int status)
{
    String h = "<section><p class=e>";
    h += status == 404   ? "Not found: the message was evicted (retention, quota) or never existed."
         : status == 400 ? "The page link is no longer valid (the message store was rebuilt or wiped)."
                         : "The message store is not available right now (starting, busy or low on memory) - "
                           "reload in a moment.";
    h += "</p><p><a href='/msg/in'>Received messages</a> - <a href='/msg/out'>Sent messages</a></p></section>";
    return h;
}

static void sendStorePage(AsyncWebServerRequest *request, const StoreTask::ReadParams &p, const char *tab,
                          const String &formToken)
{
    // The peak of the whole page: the StoreTask's copy (<= the 8 kB render
    // buffer; it is admitted again in the task when it is made) on top of
    // a streamed page (head / foot, the piece, the send buffer, lwIP)
    if (rejectLowMemory(request, StoreTask::RENDER_BUFFER, HeapGuard::STREAMED_PAGE_PEAK + StoreTask::RENDER_BUFFER))
    {
        return;
    }
    const int slot = StoreTask::submitRead(p);
    if (slot < 0)
    {
        sendBusy(request);
        return;
    }
    struct State
    {
        int slot = -1;
        uint32_t t0 = 0;
        uint8_t *data = nullptr; // the StoreTask's page (malloc'ed in the task)
        size_t len = 0;
        String head, foot, notice;
        uint8_t phase = 0; // 0 waiting, 1 head, 2 page, 3 foot, 4 done
        size_t pos = 0;
        const char *tab = "in";
        bool started = false;
        WebForms::MarkFiller filler;
        explicit State(const char *token) : filler(token) {}
        ~State()
        {
            if (slot >= 0)
            {
                StoreTask::release(slot);
            }
            free(data);
        }
    };
    std::shared_ptr<State> st(new (std::nothrow) State(formToken.c_str()));
    if (!st)
    {
        StoreTask::release(slot);
        request->send(503, "text/plain", "Low memory, try again");
        return;
    }
    st->slot = slot;
    st->t0 = millis();
    st->tab = tab;
    AsyncWebServerResponse *r =
        request->beginChunkedResponse("text/html", [st](uint8_t *buffer, size_t maxLen, size_t) -> size_t {
            if (firstByte(st->started, buffer, maxLen))
            {
                return 1;
            }
            for (;;)
            {
                switch (st->phase)
                {
                case 0:
                {
                    int status = 0;
                    uint8_t *d = nullptr;
                    size_t n = 0;
                    if (!StoreTask::take(st->slot, &d, &n, &status))
                    {
                        if (millis() - st->t0 < READ_WAIT_MS)
                        {
                            return RESPONSE_TRY_AGAIN;
                        }
                        StoreTask::release(st->slot);
                        status = 503;
                    }
                    st->slot = -1;
                    st->data = d;
                    st->len = n;
                    if (status != 200 || !d)
                    {
                        st->notice = messageNotice(status);
                    }
                    st->head = Pages::msgHead(st->tab);
                    st->phase = 1;
                    st->pos = 0;
                    break;
                }
                case 1:
                case 3:
                {
                    const String &s = st->phase == 1 ? st->head : st->foot;
                    if (st->pos < s.length())
                    {
                        const size_t n = std::min(maxLen, s.length() - st->pos);
                        memcpy(buffer, s.c_str() + st->pos, n);
                        st->pos += n;
                        return n;
                    }
                    if (st->phase == 1)
                    {
                        st->head = String();
                        st->phase = 2;
                    }
                    else
                    {
                        st->phase = 4;
                    }
                    st->pos = 0;
                    break;
                }
                case 2:
                {
                    const char *src = st->notice.length() ? st->notice.c_str() : (const char *)st->data;
                    const size_t len = st->notice.length() ? st->notice.length() : st->len;
                    const size_t n = st->filler.fill(buffer, maxLen, src, len, st->pos);
                    if (n)
                    {
                        return n;
                    }
                    free(st->data);
                    st->data = nullptr;
                    st->foot = Pages::msgFoot();
                    st->phase = 3;
                    st->pos = 0;
                    break;
                }
                default:
                    return 0;
                }
            }
        });
    htmlHeaders(r);
    request->send(r);
}

static bool queryU32(AsyncWebServerRequest *request, const char *name, uint32_t &out)
{
    const AsyncWebParameter *p = request->getParam(name);
    out = 0;
    return !p || p->value().length() == 0 || Api::parseU32(p->value().c_str(), out);
}

void WebPortal::handleMsgIn(AsyncWebServerRequest *request)
{
    StoreTask::ReadParams p;
    p.kind = StoreTask::Read::UiInbox;
    if (!queryU32(request, "before", p.a))
    {
        formError(request, "Messages", "Invalid page link", "/msg/in");
        return;
    }
    sendStorePage(request, p, "in", auth.formToken(request));
}

void WebPortal::handleMsgInOne(AsyncWebServerRequest *request)
{
    StoreTask::ReadParams p;
    p.kind = StoreTask::Read::UiInboxOne;
    if (!queryU32(request, "id", p.a) || !p.a)
    {
        formError(request, "Messages", "Invalid message id", "/msg/in");
        return;
    }
    sendStorePage(request, p, "in", auth.formToken(request));
}

void WebPortal::handleMsgOut(AsyncWebServerRequest *request)
{
    StoreTask::ReadParams p;
    p.kind = StoreTask::Read::UiSent;
    const AsyncWebParameter *c = request->getParam("c");
    if (c && c->value().length())
    {
        if (c->value().length() != Api::CURSOR_LEN)
        {
            formError(request, "Messages", "Invalid page link", "/msg/out");
            return;
        }
        memcpy(p.cursor, c->value().c_str(), Api::CURSOR_LEN + 1);
    }
    sendStorePage(request, p, "out", auth.formToken(request));
}

void WebPortal::handleMsgOutOne(AsyncWebServerRequest *request)
{
    StoreTask::ReadParams p;
    p.kind = StoreTask::Read::UiSms;
    if (!queryU32(request, "id", p.a) || !p.a)
    {
        formError(request, "Messages", "Invalid message id", "/msg/out");
        return;
    }
    sendStorePage(request, p, "out", auth.formToken(request));
}

// A write of the admin interface through the API's write jobs (send,
// cancel, ack: StoreTask, Api/StoreOps.h): the result page is built when
// the job is done, from its JSON reply. As the API (design 2): a job still
// waiting after 5 s is cancelled by compare-and-swap - when the cancel wins
// nothing was written; a job being written always finishes. A client that
// leaves abandons the slot (Store/WriteSlots.h: freed by whichever side
// ends last)
using WriteResult = std::function<String(const Api::Reply &reply, const char *json)>;
static constexpr uint32_t WRITE_DEADLINE_MS = 5000;

// A malloc'ed body block that is freed unless it was handed on (an
// allocation that throws between the malloc and the hand-over)
struct BlockGuard
{
    char *p = nullptr;
    ~BlockGuard() { free(p); }
    char *take()
    {
        char *q = p;
        p = nullptr;
        return q;
    }
};

// block: the body (malloc'ed, len bytes, NUL-terminated; nullptr when len
// is 0) - passes to the job (or is freed here when it cannot be submitted)
static void sendWritePage(AsyncWebServerRequest *request, const StoreTask::WriteParams &p, char *block, size_t len,
                          const String &formToken, WriteResult result)
{
    const int slot = StoreTask::submitWrite(p, block, block, len);
    if (slot < 0)
    {
        free(block); // still ours
        // The write jobs (2) are shared with the API: a burst of API writes
        // answers the admin's action "busy" (documented)
        sendBusy(request);
        return;
    }
    struct State
    {
        int slot = -1;
        uint32_t t0 = 0;
        String page;
        size_t pos = 0;
        bool built = false;
        bool started = false;
        WriteResult result;
        String token;
        ~State()
        {
            if (slot >= 0)
            {
                StoreTask::abandonWrite(slot);
            }
        }
    };
    std::shared_ptr<State> st(new (std::nothrow) State);
    if (!st)
    {
        StoreTask::abandonWrite(slot); // the job (and its block) is the task's: it ends, nobody answers
        request->send(503, "text/plain", "Low memory, try again");
        return;
    }
    st->slot = slot;
    st->t0 = millis();
    st->result = std::move(result);
    st->token = formToken;
    AsyncWebServerResponse *r =
        request->beginChunkedResponse("text/html", [st](uint8_t *buffer, size_t maxLen, size_t) -> size_t {
            if (firstByte(st->started, buffer, maxLen))
            {
                return 1;
            }
            if (!st->built)
            {
                const char *d = nullptr;
                size_t n = 0;
                Api::Reply rp;
                if (StoreTask::pollWrite(st->slot, &d, &n, &rp) != StoreTask::Poll::Done)
                {
                    if (millis() - st->t0 < WRITE_DEADLINE_MS || !StoreTask::cancelWrite(st->slot))
                    {
                        return RESPONSE_TRY_AGAIN;
                    }
                    st->slot = -1; // cancelled: the task frees the slot, nothing was written
                    st->page = Pages::notice("Busy", "The message store did not take the request within 5 s - "
                                                     "nothing was changed. Try again.",
                                             "/msg/out", 0);
                }
                else
                {
                    // The reply stays in the slot until it is released: the
                    // page is built from it in place (no copy)
                    st->page = st->result(rp, d);
                    StoreTask::releaseWrite(st->slot);
                    st->slot = -1;
                }
                fillMarks(st->page, st->token);
                st->built = true;
            }
            const size_t n = std::min(maxLen, st->page.length() - st->pos);
            memcpy(buffer, st->page.c_str() + st->pos, n);
            st->pos += n;
            return n;
        });
    htmlHeaders(r);
    request->send(r);
}

static bool formId(AsyncWebServerRequest *request, uint32_t &id)
{
    const AsyncWebParameter *p = request->getParam("id", true);
    return p && Api::parseId(p->value().c_str(), id);
}

void WebPortal::handleMsgAck(AsyncWebServerRequest *request)
{
    if (rejectLowMemory(request, Pages::SMALL_PAGE))
    {
        return;
    }
    uint32_t id = 0;
    if (!formId(request, id))
    {
        formError(request, "Not acknowledged", "Invalid message id", "/msg/in");
        return;
    }
    StoreTask::WriteParams p;
    p.kind = StoreTask::Write::Ack;
    const String token = auth.formToken(request);
    WriteResult result = [id](const Api::Reply &rp, const char *json) {
        char back[32];
        snprintf(back, sizeof(back), "/msg/i?id=%lu", (unsigned long)id);
        if (rp.status == 200)
        {
            return Pages::notice("Acknowledged", "Received message " + String((unsigned long)id) +
                                                     " is acknowledged (as POST /api/v1/inbox/ack).",
                                 back, 2);
        }
        char msg[112];
        WebForms::replyString(json, "message", msg, sizeof(msg));
        return Pages::notice("Not acknowledged", String(msg), back, 0);
    };
    BlockGuard body;
    body.p = (char *)malloc(32);
    if (!body.p)
    {
        request->send(503, "text/plain", "Low memory, try again");
        return;
    }
    const int n = snprintf(body.p, 32, "{\"ids\":[%lu]}", (unsigned long)id);
    sendWritePage(request, p, body.take(), (size_t)n, token, std::move(result));
}

void WebPortal::handleMsgCancel(AsyncWebServerRequest *request)
{
    if (rejectLowMemory(request, Pages::SMALL_PAGE))
    {
        return;
    }
    uint32_t id = 0;
    if (!formId(request, id))
    {
        formError(request, "Not canceled", "Invalid message id", "/msg/out");
        return;
    }
    StoreTask::WriteParams p;
    p.kind = StoreTask::Write::Cancel;
    p.id = id;
    sendWritePage(request, p, nullptr, 0, auth.formToken(request), [id](const Api::Reply &rp, const char *json) {
        char back[32];
        snprintf(back, sizeof(back), "/msg/o?id=%lu", (unsigned long)id);
        char text[112];
        if (rp.status == 200)
        {
            WebForms::replyString(json, "status", text, sizeof(text));
            return Pages::notice("Canceled", "The parts of message " + String((unsigned long)id) +
                                                 " not sent yet were canceled; its status is now " + text + ".",
                                 back, 2);
        }
        WebForms::replyString(json, "message", text, sizeof(text));
        return Pages::notice("Not canceled", String(text), back, 0);
    });
}

static void newNonce(char out[WebForms::NONCE_LEN + 1])
{
    uint8_t r[WebForms::NONCE_LEN / 2];
    SecureRandom::fill(r, sizeof(r));
    for (size_t i = 0; i < sizeof(r); i++)
    {
        snprintf(out + 2 * i, 3, "%02x", r[i]);
    }
}

void WebPortal::handleSend(AsyncWebServerRequest *request)
{
    if (rejectLowMemory(request, Pages::SEND_PAGE))
    {
        return;
    }
    Pages::SendView v;
    newNonce(v.nonce);
    v.bench = GatewayOta::benchBuild();
    v.timeValid = time(nullptr) > 1700000000;
    page(request, 200, Pages::send(v, ""));
}

// The reserved idempotency namespace of the admin interface (the uid of
// an API key is random and never 0; the hash covers uid + key, Api/StoreOps.h)
static constexpr uint32_t WEB_KEY_UID = 0x57454231; // "WEB1"

void WebPortal::handleSendPost(AsyncWebServerRequest *request)
{
    // The request's own parameters (they live as long as the request and
    // its response): read in place, no copies of the text
    const AsyncWebParameter *textParam = request->getParam("text", true);
    const char *text = textParam ? textParam->value().c_str() : "";
    // Admission: the JSON body block (<= 4 kB) and, after a
    // refusal, the form again with the text escaped (a text of '&' grows
    // fivefold) - a String page (twice its size while it goes out)
    const size_t echo = Pages::SEND_PAGE + HtmlEscape::escapedLength(text);
    if (rejectLowMemory(request, echo, HeapGuard::stringPagePeak(echo) + StoreTask::WRITE_BODY))
    {
        return;
    }
    std::shared_ptr<Pages::SendView> v(new (std::nothrow) Pages::SendView);
    if (!v)
    {
        request->send(503, "text/plain", "Low memory, try again");
        return;
    }
    v->to = param(request, "to");
    v->to.trim();
    v->text = text;
    v->encoding = param(request, "encoding");
    v->report = request->hasParam("report", true);
    const String nonce = param(request, "nonce");
    // Only a nonce of this page's form is echoed back; anything else is
    // replaced (and the form refused: it is incomplete)
    if (WebForms::validNonce(nonce.c_str()))
    {
        memcpy(v->nonce, nonce.c_str(), WebForms::NONCE_LEN + 1);
    }
    else
    {
        newNonce(v->nonce);
    }
    v->bench = GatewayOta::benchBuild();
    v->timeValid = time(nullptr) > 1700000000;
    WebForms::SendForm f;
    f.to = v->to.c_str();
    f.text = text;
    f.encoding = v->encoding.c_str();
    f.report = v->report;
    f.nonce = nonce.c_str();
    if (const char *e = WebForms::checkSend(f))
    {
        page(request, 400, Pages::send(*v, e));
        return;
    }
    if (FlashPermit::quiesced())
    {
        page(request, 503, Pages::send(*v, "A firmware upload is running - try again after it"));
        return;
    }
    // The JSON body straight into the write job's block (no String body,
    // no second copy: the block passes to the job)
    BlockGuard block;
    block.p = (char *)malloc(StoreTask::WRITE_BODY + 1);
    if (!block.p)
    {
        request->send(503, "text/plain", "Low memory, try again");
        return;
    }
    WebForms::BufSink body(block.p, StoreTask::WRITE_BODY + 1);
    WebForms::appendSendBody(body, f);
    if (body.overflow())
    {
        page(request, 400, Pages::send(*v, "The text is too long (at most 10 parts can be sent)"));
        return;
    }
    StoreTask::WriteParams p;
    p.kind = StoreTask::Write::PostSms;
    p.keySlot = Store::WEB_KEY_ID;
    p.keyUid = WEB_KEY_UID;
    p.hasIdem = true;
    p.idemLen = (uint8_t)snprintf(p.idem, sizeof(p.idem), "web-%s", nonce.c_str());
    logger.info("Test SMS submitted in the web interface");
    const String token = auth.formToken(request);
    WriteResult result = [v](const Api::Reply &rp, const char *json) {
        if (rp.status == 202)
        {
            const uint32_t id = WebForms::replyNumber(json, "id");
            char enc[12];
            WebForms::replyString(json, "encoding", enc, sizeof(enc));
            char back[32];
            snprintf(back, sizeof(back), "/msg/o?id=%lu", (unsigned long)id);
            String m = "Message " + String((unsigned long)id) + " is in the queue: " +
                       String((unsigned long)WebForms::replyNumber(json, "parts")) + " part(s), " + enc +
                       (rp.replay ? ". This form had been sent already - it is the same message, not a second one."
                                  : ".");
            String link = "<p><a class=b href='";
            link += back;
            link += "'>Show the message</a></p>";
            return Pages::notice("Queued", m, back, 0, link);
        }
        char msg[112];
        WebForms::replyString(json, "message", msg, sizeof(msg));
        String e = msg[0] ? String(msg) : String("Not sent (HTTP ") + String(rp.status) + ")";
        if (rp.retryAfterS)
        {
            e += " - try again in " + String((unsigned long)rp.retryAfterS) + " s";
        }
        return Pages::send(*v, e);
    };
    sendWritePage(request, p, block.take(), body.n, token, std::move(result));
}

void WebPortal::handleStatusClear(AsyncWebServerRequest *request)
{
    auto job = std::make_shared<StoreTask::Job>();
    job->work = [](StoreTask::Job &j, Store::MessageStore &s, const Store::Clock &) {
        s.clearAlarms();
        j.result = "ok";
    };
    if (!StoreTask::submit(job))
    {
        sendBusy(request);
        return;
    }
    logger.warning("Storage alarms cleared in the web interface");
    page(request, 200,
         Pages::notice("Alarms cleared", "The storage alarms were cleared; they come back with a new problem.", "/",
                       2));
}

void WebPortal::handleCost(AsyncWebServerRequest *request)
{
    if (rejectLowMemory(request, Pages::COST_PAGE))
    {
        return;
    }
    std::unique_ptr<Pages::KeysView> v(new (std::nothrow) Pages::KeysView);
    std::unique_ptr<StoreTask::View> sv(new (std::nothrow) StoreTask::View);
    if (!v || !sv)
    {
        request->send(503, "text/plain", "Low memory, try again");
        return;
    }
    v->cfg = ApiKeys::snapshot();
    *sv = StoreTask::view();
    v->partsHour = sv->st.costHour;
    v->partsDay = sv->st.costDay;
    v->timeValid = time(nullptr) > 1700000000;
    page(request, 200, Pages::cost(*v, ""));
}
