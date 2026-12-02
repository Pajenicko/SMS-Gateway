/**
 * SMS Gateway Pro
 *
 * ApiServer - see ApiServer.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "ApiServer.h"

#include <atomic>
#include <esp_heap_caps.h>
#include <esp_timer.h>
#include <mutex>

#include "../Api/Keys.h"
#include "../Api/Requests.h"
#include "../Api/Throttle.h"
#include "../Hardware/FlashPermit.h"
#include "../Hardware/HeapGuard.h"
#include "../Modem/AtParse.h"
#include "../Modem/ModemTask.h"
#include "../Notify/NotifyTask.h"
#include "../config.h"
#include "ApiKeys.h"
#include "WebServer.h"
#if defined(SMSGW_BENCH_TESTS) && __has_include("BenchAllow.local.h")
#include "BenchAllow.local.h" // #define SMSGW_BENCH_ALLOW "+420...": never committed
#endif

extern const char GW_REJECT_ATTR[];
extern const char GW_API_ATTR[] = "gw_api";

extern uint32_t gwLoopStep; // src/main.cpp (a breadcrumb for a task watchdog reset)

namespace ApiServer
{
namespace
{
Logger *log_ = nullptr;

// --- counters --------------------------------------------------------------------------------
std::atomic<uint32_t> cRequests{0}, c2xx{0}, c4xx{0}, c5xx{0}, cUnauth{0}, cThrottled{0}, cLimited{0}, cAccepted{0},
    cReplays{0}, cBusy{0}, cTimeout{0}, cLow{0}, cNotReady{0}, cQueueFull{0}, cStorage{0}, cMaint{0};

void count(int status, Api::Err e)
{
    (status < 300 ? c2xx : status < 500 ? c4xx : c5xx)++;
    switch (e)
    {
    case Api::Err::Unauthorized:
        cUnauth++;
        break;
    case Api::Err::RateLimited:
        cThrottled++;
        break;
    case Api::Err::LimitExceeded:
        cLimited++;
        break;
    case Api::Err::Busy:
        cBusy++;
        break;
    case Api::Err::Timeout:
        cTimeout++;
        break;
    case Api::Err::LowMemory:
        cLow++;
        break;
    case Api::Err::NotReady:
        cNotReady++;
        break;
    case Api::Err::QueueFull:
        cQueueFull++;
        break;
    case Api::Err::StorageError:
        cStorage++;
        break;
    case Api::Err::Maintenance:
        cMaint++;
        break;
    default:
        break;
    }
}

// The failed-token throttle (AsyncTCP task only)
Api::Throttle throttle_;

uint64_t nowMs()
{
    return (uint64_t)(esp_timer_get_time() / 1000);
}

// --- routes ----------------------------------------------------------------------------------
enum class Route : uint8_t
{
    Unknown,
    Healthz,
    Status,
    SmsPost,
    SmsList,
    SmsActive,
    SmsOne,
    SmsCancel,
    InboxList,
    InboxOne,
    InboxAck,
#if defined(SMSGW_BENCH_TESTS)
    BenchSending,
#endif
};

struct RouteInfo
{
    Route route = Route::Unknown;
    uint8_t scope = 0;      // 0 = no token needed
    bool body = false;      // a JSON body is read
    bool methodOk = true;
    const char *allow = ""; // Allow header of a 405
    uint32_t id = 0;
};

RouteInfo routeOf(const String &url, WebRequestMethodComposite m)
{
    RouteInfo r;
    const bool get = m == HTTP_GET, post = m == HTTP_POST;
    auto is = [&](Route route, bool ok, const char *allow, uint8_t scope, bool body = false) {
        r.route = route;
        r.methodOk = ok;
        r.allow = allow;
        r.scope = scope;
        r.body = body;
        return r;
    };
    if (!url.startsWith("/api/v1/"))
    {
        return r;
    }
    const char *p = url.c_str() + 8;
    if (strcmp(p, "healthz") == 0)
    {
        return is(Route::Healthz, get, "GET", 0);
    }
    if (strcmp(p, "status") == 0)
    {
        return is(Route::Status, get, "GET", Api::SCOPE_READ);
    }
    if (strcmp(p, "sms") == 0)
    {
        return post ? is(Route::SmsPost, true, "", Api::SCOPE_SEND, true)
                    : is(Route::SmsList, get, "GET, POST", Api::SCOPE_READ);
    }
    if (strcmp(p, "sms/active") == 0)
    {
        return is(Route::SmsActive, get, "GET", Api::SCOPE_READ);
    }
    if (strcmp(p, "inbox") == 0)
    {
        return is(Route::InboxList, get, "GET", Api::SCOPE_READ);
    }
    if (strcmp(p, "inbox/ack") == 0)
    {
        return is(Route::InboxAck, post, "POST", Api::SCOPE_READ, true);
    }
#if defined(SMSGW_BENCH_TESTS)
    if (strcmp(p, "bench/sending") == 0)
    {
        return is(Route::BenchSending, post, "POST", Api::SCOPE_ADMIN, true);
    }
#endif
    // /sms/{id}, /sms/{id}/cancel, /inbox/{id}
    char idText[12];
    const char *rest = nullptr;
    bool inbox = false;
    if (strncmp(p, "sms/", 4) == 0)
    {
        rest = p + 4;
    }
    else if (strncmp(p, "inbox/", 6) == 0)
    {
        rest = p + 6;
        inbox = true;
    }
    if (!rest)
    {
        return r;
    }
    size_t k = 0;
    while (rest[k] && rest[k] != '/' && k < sizeof(idText) - 1)
    {
        idText[k] = rest[k];
        k++;
    }
    idText[k] = '\0';
    uint32_t id = 0;
    if (!Api::parseId(idText, id))
    {
        return r;
    }
    const char *tail = rest + k;
    if (!*tail)
    {
        r.id = id;
        return inbox ? is(Route::InboxOne, get, "GET", Api::SCOPE_READ) : is(Route::SmsOne, get, "GET", Api::SCOPE_READ);
    }
    if (!inbox && strcmp(tail, "/cancel") == 0)
    {
        r.id = id;
        return is(Route::SmsCancel, post, "POST", Api::SCOPE_SEND);
    }
    return r;
}

// --- per-request state (request->_tempObject, freed by the library) ---------------------------
struct ApiReq
{
    Route route;
    bool early;    // answered at the end of the headers
    uint8_t scopes;
    int8_t slot;   // the key (-1 = none)
    uint32_t uid;
    uint32_t id;
    uint32_t hourLimit, dayLimit;
    size_t bodyCap; // bytes allocated after the struct
    size_t bodyLen;
    char body[1];   // bodyCap + 1
};

void addCommon(AsyncWebServerResponse *r, uint32_t retryAfterS)
{
    r->addHeader("Cache-Control", "no-store");
    if (retryAfterS)
    {
        char t[12];
        snprintf(t, sizeof(t), "%lu", (unsigned long)retryAfterS);
        r->addHeader("Retry-After", t);
    }
}

void sendError(AsyncWebServerRequest *request, Api::Err e, const char *message, uint32_t retryAfterS = 0,
               const char *allow = nullptr)
{
    char b[224];
    Api::envelope(b, sizeof(b), e, message);
    const Api::ErrInfo &i = Api::errInfo(e);
    AsyncWebServerResponse *r = request->beginResponse(i.status, "application/json", b);
    addCommon(r, retryAfterS ? retryAfterS : i.retryAfterS);
    if (allow && allow[0])
    {
        r->addHeader("Allow", allow);
    }
    if (e == Api::Err::Unauthorized)
    {
        r->addHeader("WWW-Authenticate", "Bearer realm=\"sms-gateway\""); // RFC 6750
    }
    count(i.status, e);
    request->send(r);
}

// Answered at the end of the headers: the body (if any) is dropped unread
void early(AsyncWebServerRequest *request, Api::Err e, const char *message, uint32_t retryAfterS = 0,
           const char *allow = nullptr)
{
    ApiReq *a = (ApiReq *)request->_tempObject;
    if (a)
    {
        a->early = true;
    }
    request->setAttribute(GW_REJECT_ATTR, true);
    request->pause(); // send() goes out at once from a paused request
    sendError(request, e, message, retryAfterS, allow);
}

// --- paused requests (reads and writes) ----------------------------------------------------------
struct Pending
{
    AsyncWebServerRequestPtr req;
    bool write = false;
    int slot = -1;
    uint32_t t0 = 0;
    uint32_t gen = 0;
    bool used = false;
    bool gone = false;
};
constexpr size_t PENDING = 4 + StoreTask::WRITE_SLOTS; // = the read and write job pools
constexpr uint32_t JOB_DEADLINE_MS = 5000;            // design 2
std::recursive_mutex mtx_; // our onDisconnect handlers and every send from the loop task
Pending pending_[PENDING];
uint32_t gen_ = 0;
std::atomic<uint32_t> goneCancelled{0}, goneDropped{0};

// AsyncTCP task: the request waits for its job (pump() answers it)
bool park(AsyncWebServerRequest *request, bool write, int slot)
{
    std::lock_guard<std::recursive_mutex> l(mtx_);
    size_t i = 0;
    while (i < PENDING && pending_[i].used)
    {
        i++;
    }
    if (i == PENDING)
    {
        return false; // cannot happen: as many entries as jobs
    }
    const uint32_t gen = ++gen_;
    pending_[i].req = request->pause();
    pending_[i].write = write;
    pending_[i].slot = slot;
    pending_[i].t0 = millis();
    pending_[i].gen = gen;
    pending_[i].used = true;
    pending_[i].gone = false;
    request->onDisconnect([i, gen]() {
        std::lock_guard<std::recursive_mutex> g(mtx_);
        if (pending_[i].used && pending_[i].gen == gen)
        {
            pending_[i].gone = true;
        }
    });
    return true;
}

// --- bench allowlist ---------------------------------------------------------------------------
#if defined(SMSGW_BENCH_TESTS)
// Bench builds send only to the numbers of SMSGW_BENCH_ALLOW (comma
// separated; only in the git-ignored src/Web/BenchAllow.local.h, never
// committed: it holds a real phone number) and the unallocated
// +999123456789 (M2: refused by the network, CMS 21). Without the file a
// bench build sends nothing at all (fails closed)
bool benchAllowed(const char *e164)
{
#if defined(SMSGW_BENCH_ALLOW)
    if (strcmp(e164, "+999123456789") == 0)
    {
        return true;
    }
    const String list = String(",") + SMSGW_BENCH_ALLOW + ",";
    return e164[0] == '+' && list.indexOf(String(",") + e164 + ",") >= 0;
#else
    (void)e164;
    return false;
#endif
}
#endif

// --- the StoreTask's status source ------------------------------------------------------------
void fillStatus(Api::StatusInput &in)
{
    static Modem::Status m; // called in the StoreTask only: off its 6 kB stack
    m = Modem::status();
    in.fw = FIRMWARE_VERSION;
    in.uptimeS = (uint32_t)(esp_timer_get_time() / 1000000);
    in.modemState = Modem::stateName(m.state);
    in.canSend = m.state == Modem::State::Ready && m.sendReady;
    in.maintenance = FlashPermit::quiesced();
    in.sim = m.sim;
    in.op = m.op;
    in.regStat = m.regStat;
    in.regText = AtParse::regText(m.regStat);
    in.csq = m.csq;
    in.dbm = m.dbm;
    in.meUsed = m.meUsed;
    in.meTotal = m.meTotal;
    in.smscMissing = m.smscKnown && !m.smscOk;
    const HeapGuard::Heap h = HeapGuard::usable();
    in.heapFree = (uint32_t)h.free;
    in.heapLargest = (uint32_t)h.largest;
    in.heapMin = (uint32_t)heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
    in.counters = counters();
    static NotifyTask::View nv; // the strings below point into it
    nv = NotifyTask::view();
    for (size_t c = 0; c < Notify::CHANNELS; c++)
    {
        const NotifyTask::ChannelView &v = nv.ch[c];
        Api::StatusInput::Channel &o = in.notify[c];
        o.enabled = v.enabled;
        o.state = v.state;
        o.backlog = v.backlog;
        o.delivered = v.delivered;
        o.failed = v.failed;
        o.givenUp = v.givenUp;
        o.dropped = v.dropped;
        o.skipped = v.skipped;
        o.lastStatus = v.lastStatus;
        o.lastError = v.lastError;
        o.lastSuccess = v.lastSuccess;
        o.retryInS = v.retryInS;
        o.transport = v.transport;
        o.verify = v.verify[0] ? v.verify : nullptr;
    }
}

void costSource(Api::CostSettings &c)
{
    ApiKeys::cost(c);
}

// --- the handler ---------------------------------------------------------------------------------
class ApiHandler : public AsyncWebHandler
{
public:
    ApiHandler() { setSkipServerMiddlewares(true); }

    bool isRequestHandlerTrivial() const override { return false; }

    // End of the headers, before the body (see ApiServer.h)
    bool canHandle(AsyncWebServerRequest *request) const override
    {
        const String &url = request->url();
        if (!url.startsWith("/api/"))
        {
            return false;
        }
        cRequests++;
        const RouteInfo ri = routeOf(url, request->method());
        const size_t clen = request->contentLength();
        // The per-request state; room for the body only once the request is
        // authorised (below): a refused request never holds a body buffer
        ApiReq *a = (ApiReq *)calloc(1, sizeof(ApiReq));
        request->_tempObject = a;
        if (!a)
        {
            early(request, Api::Err::LowMemory, "no memory for the request");
            return true;
        }
        a->route = ri.route;
        a->slot = -1;
        a->id = ri.id;
        // The REST API is never served on the access point (design 6.1)
        if (isSoftApClient(request))
        {
            early(request, Api::Err::Forbidden, "the API is not available on the access point");
            return true;
        }
        if (ri.route == Route::Unknown)
        {
            early(request, Api::Err::NotFound, "no such endpoint");
            return true;
        }
        if (!ri.methodOk)
        {
            early(request, Api::Err::MethodNotAllowed, "method not allowed", 0, ri.allow);
            return true;
        }
        if (ri.scope)
        {
            const AsyncWebHeader *h = request->getHeader("Authorization");
            const char *tok = nullptr;
            size_t tl = 0;
            ApiKeys::Auth au;
            const bool bearer = h && Api::bearerToken(h->value().c_str(), tok, tl);
            // Hashed and compared even without a bearer token (the same work)
            const bool ok = ApiKeys::verify(bearer ? tok : "", bearer ? tl : 0, au) && bearer;
            if (!ok)
            {
                uint32_t ra = 0;
                if (!throttle_.fail(nowMs(), ra))
                {
                    early(request, Api::Err::RateLimited, "too many requests with invalid tokens - try again later",
                          ra);
                }
                else
                {
                    early(request, Api::Err::Unauthorized,
                          bearer ? "invalid token" : "an Authorization: Bearer <token> header is required");
                }
                return true;
            }
            if (!Api::allows(au.scopes, ri.scope))
            {
                early(request, Api::Err::Forbidden, "the key does not have the scope for this endpoint");
                return true;
            }
            a->slot = (int8_t)au.slot;
            a->uid = au.uid;
            a->scopes = au.scopes;
            a->hourLimit = au.hourLimit;
            a->dayLimit = au.dayLimit;
            ApiKeys::touch(au.slot);
        }
        if (clen > Api::MAX_BODY)
        {
            early(request, Api::Err::PayloadTooLarge, "the body is larger than 4096 bytes");
            return true;
        }
        if (ri.body && clen > 0 && request->contentType() != "application/json")
        {
            early(request, Api::Err::UnsupportedMediaType, "the body must be Content-Type: application/json");
            return true;
        }
        if (ri.route == Route::SmsPost)
        {
            const AsyncWebHeader *k = request->getHeader("Idempotency-Key");
            if (k && !Api::validIdemKey(k->value().c_str(), k->value().length()))
            {
                early(request, Api::Err::InvalidIdempotencyKey,
                      "Idempotency-Key: 1 to 64 printable ASCII characters");
                return true;
            }
        }
        if (ri.body && clen > 0)
        {
            // Authorised: the body buffer (<= 4 kB; at most 6 requests are
            // received at once, patch), admitted against the 8-bit heap
            const HeapGuard::Heap h = HeapGuard::usable();
            ApiReq *b = nullptr;
            if (h.free >= clen + HeapGuard::BASE_RESERVE + HeapGuard::ACTIVE_GROWTH + HeapGuard::extraReserve() +
                              HeapGuard::streamingGrowth() + HeapGuard::tlsGrowth() &&
                h.largest > clen + 64)
            {
                b = (ApiReq *)realloc(a, sizeof(ApiReq) + clen);
            }
            if (!b)
            {
                early(request, Api::Err::LowMemory, "no memory for the body - try again");
                return true;
            }
            a = b;
            request->_tempObject = a;
            a->bodyCap = clen;
            a->body[0] = '\0';
        }
        if (clen > 0 && a->slot >= 0)
        {
            // Authenticated, <= 4 kB: the limits of a logged-in session (design 6.4)
            request->setAttribute(GW_API_ATTR, true);
        }
        return true;
    }

    void handleBody(AsyncWebServerRequest *request, uint8_t *data, size_t len, size_t index, size_t) override
    {
        ApiReq *a = (ApiReq *)request->_tempObject;
        if (!a || a->early || index >= a->bodyCap)
        {
            return;
        }
        const size_t n = std::min(len, a->bodyCap - index);
        memcpy(a->body + index, data, n);
        a->bodyLen = std::max(a->bodyLen, index + n);
        a->body[a->bodyLen] = '\0';
    }

    void handleRequest(AsyncWebServerRequest *request) override
    {
        ApiReq *a = (ApiReq *)request->_tempObject;
        if (!a || a->early)
        {
            return; // answered at the end of the headers
        }
        if (a->slot >= 0)
        {
            // Revoked (or replaced) since the headers were checked
            ApiKeys::Auth au;
            if (!ApiKeys::current(a->slot, a->uid, au))
            {
                sendError(request, Api::Err::Unauthorized, "the key was revoked");
                return;
            }
        }
        switch (a->route)
        {
        case Route::Healthz:
            healthz(request);
            return;
        case Route::SmsPost:
        case Route::SmsCancel:
        case Route::InboxAck:
#if defined(SMSGW_BENCH_TESTS)
        case Route::BenchSending:
#endif
            write(request, a);
            return;
        default:
            read(request, *a);
            return;
        }
    }

private:
    static void healthz(AsyncWebServerRequest *request)
    {
        const StoreTask::View v = StoreTask::view();
        if (!Api::healthy(StoreTask::ready(), v.st.alarmStorage))
        {
            sendError(request, Api::Err::NotReady, "not healthy");
            return;
        }
        AsyncWebServerResponse *r = request->beginResponse(200, "application/json", "{\"status\":\"ok\"}");
        addCommon(r, 0);
        count(200, Api::Err::Count);
        request->send(r);
    }

    static const char *param(AsyncWebServerRequest *request, const char *name)
    {
        const AsyncWebParameter *p = request->getParam(name);
        return p ? p->value().c_str() : nullptr;
    }

    static void read(AsyncWebServerRequest *request, const ApiReq &a)
    {
        StoreTask::ReadParams p;
        switch (a.route)
        {
        case Route::Status:
            p.kind = StoreTask::Read::Status;
            break;
        case Route::SmsActive:
            p.kind = StoreTask::Read::Active;
            break;
        case Route::SmsOne:
            p.kind = StoreTask::Read::Sms;
            p.a = a.id;
            break;
        case Route::InboxOne:
            p.kind = StoreTask::Read::InboxOne;
            p.a = a.id;
            if (!Api::parseFlag(param(request, "raw"), p.flag))
            {
                sendError(request, Api::Err::InvalidParameter, "raw: 1 / 0");
                return;
            }
            break;
        case Route::InboxList:
            p.kind = StoreTask::Read::Inbox;
            if (const char *s = param(request, "since_id"))
            {
                if (!Api::parseU32(s, p.a))
                {
                    sendError(request, Api::Err::InvalidParameter, "since_id: a message id (0 = from the start)");
                    return;
                }
            }
            if (!Api::parseLimit(param(request, "limit"), p.limit))
            {
                sendError(request, Api::Err::InvalidParameter, "limit: 1 .. 50");
                return;
            }
            if (!Api::parseFlag(param(request, "unacked"), p.flag))
            {
                sendError(request, Api::Err::InvalidParameter, "unacked: 1 / 0");
                return;
            }
            break;
        case Route::SmsList:
        {
            p.kind = StoreTask::Read::Sent;
            if (!Api::parseLimit(param(request, "limit"), p.limit))
            {
                sendError(request, Api::Err::InvalidParameter, "limit: 1 .. 50");
                return;
            }
            if (const char *c = param(request, "cursor"))
            {
                if (strlen(c) >= sizeof(p.cursor) || !c[0])
                {
                    sendError(request, Api::Err::InvalidCursor, "the cursor is not one of this gateway");
                    return;
                }
                strcpy(p.cursor, c);
            }
            if (const char *r = param(request, "ref"))
            {
                if (strlen(r) > Api::REF_MAX || !Api::printableText(r))
                {
                    sendError(request, Api::Err::InvalidParameter, "ref: at most 64 bytes");
                    return;
                }
                strcpy(p.ref, r);
            }
            const char *f = param(request, "from");
            const char *t = param(request, "to");
            if ((f && !Api::parseIsoTime(f, p.from)) || (t && !Api::parseIsoTime(t, p.to)))
            {
                sendError(request, Api::Err::InvalidParameter,
                          "from / to: ISO-8601 times (2026-11-24T12:00:00Z, an offset or a date)");
                return;
            }
            break;
        }
        default:
            sendError(request, Api::Err::NotFound, "no such endpoint");
            return;
        }
        sendRead(request, p);
    }

    static void write(AsyncWebServerRequest *request, ApiReq *ap)
    {
        const ApiReq &a = *ap;
        StoreTask::WriteParams p;
        p.keySlot = a.slot >= 0 ? (uint8_t)a.slot : 0xFF;
        p.keyUid = a.uid;
        p.keyHourLimit = a.hourLimit;
        p.keyDayLimit = a.dayLimit;
        p.id = a.id;
        size_t len = a.bodyLen;
        switch (a.route)
        {
        case Route::SmsPost:
        {
            if (FlashPermit::quiesced())
            {
                sendError(request, Api::Err::Maintenance, "a firmware upload is running - try again after it");
                return;
            }
            p.kind = StoreTask::Write::PostSms;
            const AsyncWebHeader *k = request->getHeader("Idempotency-Key");
            if (k)
            {
                p.hasIdem = true;
                p.idemLen = (uint8_t)k->value().length(); // checked at the headers: 1..64
                memcpy(p.idem, k->value().c_str(), p.idemLen);
                p.idem[p.idemLen] = '\0';
            }
            break;
        }
        case Route::SmsCancel:
            p.kind = StoreTask::Write::Cancel;
            len = 0; // a body is ignored
            break;
        case Route::InboxAck:
            p.kind = StoreTask::Write::Ack;
            break;
#if defined(SMSGW_BENCH_TESTS)
        case Route::BenchSending:
            p.kind = StoreTask::Write::BenchHold; // {"held": true|false}, parsed in the StoreTask
            break;
#endif
        default:
            sendError(request, Api::Err::NotFound, "no such endpoint");
            return;
        }
        if (!StoreTask::ready())
        {
            sendError(request, Api::Err::NotReady, "the message store is being rebuilt");
            return;
        }
        // With a body the job takes over the request's own block (no second
        // copy, design 7): from a successful submit on, the slot frees it,
        // so the library (which frees _tempObject with the request) must
        // not see it any more
        void *block = len ? (void *)ap : nullptr;
        const int slot = StoreTask::submitWrite(p, block, len ? ap->body : nullptr, len);
        if (slot < 0)
        {
            sendError(request, Api::Err::Busy, "write jobs busy - try again", 1);
            return; // the block stays the request's
        }
        if (block)
        {
            request->_tempObject = nullptr; // ap is the job's now: not touched again here
        }
        if (!park(request, true, slot))
        {
            // Never: as many entries as jobs. The slot is abandoned
            // instead: a job that did not start is cancelled (nothing
            // written, 503 is true); one the task took already finishes and
            // the task frees its slot - never a lost write slot. Its result
            // (stored or not) is not reported to this client
            const bool notWritten = StoreTask::cancelWrite(slot);
            if (!notWritten)
            {
                StoreTask::abandonWrite(slot);
            }
            sendError(request, Api::Err::Busy,
                      notWritten ? "write jobs busy - try again"
                                 : "write jobs busy - retry with the same Idempotency-Key (the job may have run)",
                      1);
        }
    }
};
} // namespace

void begin(AsyncWebServer &server, Logger &logger)
{
    log_ = &logger;
    StoreTask::setStatusSource(fillStatus);
    StoreTask::setCostSource(costSource);
#if defined(SMSGW_BENCH_TESTS)
    StoreTask::setBenchAllow(benchAllowed);
#endif
    server.addHandler(new ApiHandler());
}

void sendRead(AsyncWebServerRequest *request, const StoreTask::ReadParams &p)
{
    const int slot = StoreTask::submitRead(p);
    if (slot < 0)
    {
        sendError(request, Api::Err::Busy, "read jobs busy - try again", 1);
        return;
    }
    if (!park(request, false, slot))
    {
        StoreTask::release(slot);
        sendError(request, Api::Err::Busy, "read jobs busy - try again", 1);
    }
}

// Loop task, every pass (see ApiServer.h for the lifetime rule)
void pump()
{
    // The page's own allocation (StoreTask::take): freed with the response
    struct Page
    {
        uint8_t *data = nullptr;
        size_t len = 0;
        bool counted = false; // in HeapGuard::streaming while the response goes out
        ~Page()
        {
            free(data);
            if (counted)
            {
                HeapGuard::streamingEnd();
            }
        }
    };
    for (size_t i = 0; i < PENDING; i++)
    {
        gwLoopStep = 31; // waiting for the lock
        std::lock_guard<std::recursive_mutex> l(mtx_); // held across the send
        gwLoopStep = 32;
        Pending &e = pending_[i];
        if (!e.used)
        {
            continue;
        }
        std::shared_ptr<AsyncWebServerRequest> rq = e.gone ? nullptr : e.req.lock();
        if (e.write)
        {
            const char *d = nullptr;
            size_t len = 0;
            Api::Reply rp;
            const bool done = StoreTask::pollWrite(e.slot, &d, &len, &rp) == StoreTask::Poll::Done;
            if (!rq)
            {
                // The client left: a job not started is cancelled (nothing
                // written), a finished one dropped (it stays stored), one
                // being written is waited for
                if (StoreTask::cancelWrite(e.slot))
                {
                    goneCancelled++;
                    e = Pending();
                }
                else if (done)
                {
                    goneDropped++;
                    StoreTask::releaseWrite(e.slot);
                    e = Pending();
                }
                continue;
            }
            if (!done)
            {
                if (millis() - e.t0 >= JOB_DEADLINE_MS && StoreTask::cancelWrite(e.slot))
                {
                    e = Pending();
                    sendError(rq.get(), Api::Err::Timeout, "the store did not start the job within 5 s - nothing was written");
                }
                continue; // a job in WRITING always finishes
            }
            AsyncWebServerResponse *r = rq->beginResponse(rp.status, "application/json", d);
            StoreTask::releaseWrite(e.slot); // the reply was copied into the response
            e = Pending();
            addCommon(r, rp.retryAfterS);
            if (rp.replay)
            {
                r->addHeader("Idempotent-Replayed", "true");
                cReplays++;
            }
            else if (rp.status == 202)
            {
                cAccepted++;
            }
            count(rp.status, rp.err);
            gwLoopStep = 33; // sending a write reply
            rq->send(r);
            continue;
        }
        // read job: the page passes to the response, the job slot is free at once
        std::shared_ptr<Page> page = std::make_shared<Page>();
        int status = 0;
        const bool done = rq && StoreTask::take(e.slot, &page->data, &page->len, &status);
        if (rq && !done && millis() - e.t0 < JOB_DEADLINE_MS)
        {
            continue; // still waiting
        }
        const int slot = e.slot;
        e = Pending();
        if (!rq || !done)
        {
            StoreTask::release(slot); // the client left / no answer in time: the job's page is dropped
            if (rq)
            {
                sendError(rq.get(), Api::Err::Timeout, "the store did not answer in time");
            }
            continue;
        }
        if (!page->data)
        {
            sendError(rq.get(), Api::Err::LowMemory, "no memory for the page");
            continue;
        }
        AsyncWebServerResponse *r = rq->beginResponse(
            "application/json", page->len, [page](uint8_t *buffer, size_t maxLen, size_t index) -> size_t {
                if (index >= page->len)
                {
                    return 0;
                }
                const size_t n = std::min(maxLen, page->len - index);
                memcpy(buffer, page->data + index, n);
                return n;
            });
        gwLoopStep = 34; // sending a read page
        page->counted = true;
        HeapGuard::streaming()++;
        r->setCode(status);
        addCommon(r, status == 503 ? (StoreTask::ready() ? 1 : 5) : 0);
        count(status, status == 503 ? (StoreTask::ready() ? Api::Err::LowMemory : Api::Err::NotReady) : Api::Err::Count);
        rq->send(r);
    }
}

void lockSends()
{
    mtx_.lock();
}

void unlockSends()
{
    mtx_.unlock();
}

void goneCounts(uint32_t &cancelled, uint32_t &dropped)
{
    cancelled = goneCancelled;
    dropped = goneDropped;
}

Api::Counters counters()
{
    Api::Counters c;
    c.requests = cRequests;
    c.ok2xx = c2xx;
    c.client4xx = c4xx;
    c.server5xx = c5xx;
    c.unauthorized = cUnauth;
    c.throttled = cThrottled;
    c.limited = cLimited;
    c.sent = cAccepted;
    c.replays = cReplays;
    c.busy = cBusy;
    c.timeout = cTimeout;
    c.lowMemory = cLow;
    c.notReady = cNotReady;
    c.queueFull = cQueueFull;
    c.storageError = cStorage;
    c.maintenance = cMaint;
    return c;
}
} // namespace ApiServer

// The patched library's poll / ack handlers (scripts/patch_asyncwebserver.py,
// AsyncTCP task) against a send from the loop task (pump)
void gwSendLock()
{
    ApiServer::lockSends();
}

void gwSendUnlock()
{
    ApiServer::unlockSends();
}
