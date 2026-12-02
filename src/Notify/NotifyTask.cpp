/**
 * SMS Gateway Pro
 *
 * NotifyTask - see NotifyTask.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "NotifyTask.h"

#include <LittleFS.h>
#include <esp_timer.h>
#include <lwip/netdb.h>
#include <lwip/sockets.h>
#include <memory>
#include <mutex>
#include <time.h>

#include "../Hardware/FlashPermit.h"
#include "../Hardware/HeapGuard.h"
#include "../Modem/ModemTask.h"
#include "../Network/Uplink.h"
#include "../Security/SecureRandom.h"
#include "../Storage/FileSystem.h"
#include "../Store/StoreTask.h"
#include "../version.h"
#include "Backoff.h"
#include "Hmac.h"
#include "Smtp.h"
#include "TlsClient.h"

extern Uplink *uplink;

namespace NotifyTask
{
namespace
{
const char *const FILE_PATH = "/notify.bin";
const char *const TMP_PATH = "/notify.tmp";
const char *const CORRUPT_PATH = "/notify.bin.corrupt";
// The uploaded CA certificates (PEM, Notify::TlsSettings::caLen)
const char *const CA_WEBHOOK = "/notify-ca-wh.pem";
const char *const CA_SMTP = "/notify-ca-smtp.pem";
const char *const CA_TMP = "/notify-ca.tmp";

// Measured on the board: at most ~3.4 kB used before
// the test / summary mail's buffers became static (webhook
// batches, SMTP with AUTH and a 535 retry, tests, heartbeats, both
// channels under the API stress) - 4.75 kB. M6 bench: 3,404 B used (1,460
// free: both channels, the test buttons, 40 received messages) - 5 kB
// keeps the 1.5 kB margin
// TLS evaluation (measured on the board): with 10 kB the HTTPS sends
// used at most 5,732 B (certificate bundle, GitHub's ECDSA chain; local
// RSA / ECDSA CAs, pins, insecure and every failure case less) - 7.5 kB
// keeps more than the 1.5 kB margin
constexpr uint32_t TASK_STACK = 7680;
// Below the loop task and the StoreTask: the network waits never matter to them
constexpr UBaseType_t TASK_PRIORITY = 1;
constexpr BaseType_t TASK_CORE = 1;
constexpr uint32_t IDLE_WAIT_MS = 1000;
constexpr uint32_t JOB_WAIT_MS = 10000; // a StoreTask job (render / cursor)
constexpr uint32_t CONNECT_MS = 5000;
constexpr uint32_t HTTP_SEND_MS = 10000;
constexpr uint32_t HTTP_RESPONSE_MS = 10000;
constexpr uint32_t SMTP_STEP_MS = 30000;

Logger *log_ = nullptr;
TaskHandle_t task_ = nullptr;

// Settings: ONE static copy (the second static copy cost 1 kB).
// my_ is written only by this task, under cfgMtx_, when it takes a saved
// configuration over from pending_ (a heap copy that lives from save() to
// the task's next pass); the task reads my_ without the lock (it is the
// only writer), settings() reads it (or pending_) under the lock
std::mutex cfgMtx_;
Notify::Config my_;
Notify::Config *pending_ = nullptr;

// The one body buffer (design 7: 4 kB), allocated only for a pass with
// something to send and freed after it (+4 kB idle heap; a
// fixed-size block that comes and goes - measured on the board),
// and the job with the StoreTask
char *body_ = nullptr;
StoreTask::NotifyJob job_;

// Heap admission before a connection: a send needs the body
// (4 kB) plus lwIP's socket, PCB and the TCP segments of the request in
// flight (measured: connCost_ in /diag); below this the channel waits
// (no failure counted). The recovery / setup access point holds the
// channels too (it takes ~30 kB while it runs)
constexpr size_t MIN_FREE = 20 * 1024;
constexpr size_t MIN_BLOCK = BODY_BUFFER + 2048;
uint32_t connCost_ = 0;  // the largest heap drop seen across a connection's send (B)
uint32_t heapHolds_ = 0; // passes held for memory / the access point

std::atomic<bool> testWanted_[Notify::CHANNELS];

// Status (copied under the mutex)
std::mutex viewMtx_;
View view_;

struct Chan
{
    Notify::Backoff backoff;
    uint32_t delivered = 0, failed = 0, givenUp = 0, skipped = 0, pendingSkipped = 0;
    int lastStatus = 0;
    char lastError[96] = "";
    uint32_t lastOk = 0, lastOkUp = 0;
    uint32_t backlog = 0;
    char state[48] = "disabled";
    char test[96] = "";
};
Chan ch_[Notify::CHANNELS];
uint32_t lastHeartbeatUp_ = 0;
uint32_t lastBatchEvents_ = 0, largestBody_ = 0;
Notify::HourlyLimit mailLimit_;
uint32_t mailSeq_ = 0;

uint32_t upS()
{
    return (uint32_t)(esp_timer_get_time() / 1000000);
}

uint32_t epochNow()
{
    const time_t t = time(nullptr);
    return t > 1700000000 ? (uint32_t)t : 0;
}

void setState(uint8_t c, const char *fmt, uint32_t v = 0)
{
    snprintf(ch_[c].state, sizeof(ch_[c].state), fmt, (unsigned long)v);
}

// A copy of the StoreTask's view (this task only: off its stack)
const StoreTask::View &storeView()
{
    static StoreTask::View v;
    v = StoreTask::view();
    return v;
}

Notify::TlsMode urlMode(const char *url);

void publish()
{
    const StoreTask::View &sv = storeView();
    std::lock_guard<std::mutex> l(viewMtx_);
    for (uint8_t c = 0; c < Notify::CHANNELS; c++)
    {
        ChannelView &v = view_.ch[c];
        const Chan &x = ch_[c];
        v.enabled = c == Notify::CH_WEBHOOK ? my_.whEnabled : my_.smtpEnabled;
        snprintf(v.state, sizeof(v.state), "%s", x.state);
        bool tls;
        const Notify::TlsSettings *t;
        if (c == Notify::CH_WEBHOOK)
        {
            tls = urlMode(my_.url) != Notify::TlsMode::None;
            t = &my_.whTls;
            snprintf(v.transport, sizeof(v.transport), "%s", tls ? "https" : "http");
        }
        else
        {
            tls = my_.smtpSec != (uint8_t)Notify::SmtpSecurity::Plain;
            t = &my_.smtpTls;
            snprintf(v.transport, sizeof(v.transport), "%s",
                     Notify::smtpSecurityKey((Notify::SmtpSecurity)my_.smtpSec));
        }
        snprintf(v.verify, sizeof(v.verify), "%s", tls ? Notify::tlsVerifyKey((Notify::TlsVerify)t->verify) : "");
        v.backlog = sv.backlog[c];
        v.delivered = x.delivered;
        v.failed = x.failed;
        v.givenUp = x.givenUp;
        v.dropped = sv.dropped[c];
        v.skipped = x.skipped;
        v.lastStatus = x.lastStatus;
        snprintf(v.lastError, sizeof(v.lastError), "%s", x.lastError);
        v.lastSuccess = x.lastOk;
        v.lastSuccessUp = x.lastOkUp;
        v.retryInS = x.backoff.waitS(upS());
        snprintf(v.test, sizeof(v.test), "%s", x.test);
    }
    view_.stackFree = task_ ? uxTaskGetStackHighWaterMark(task_) : 0;
    view_.lastBatchEvents = lastBatchEvents_;
    view_.largestBody = largestBody_;
    view_.connCost = connCost_;
    view_.heapHolds = heapHolds_;
}

// --- settings file ---------------------------------------------------------------------------

bool writeFile(const Notify::Config &c)
{
    // On the heap for the save only (no static RAM for a rare job)
    uint8_t *b = (uint8_t *)malloc(Notify::CONFIG_BYTES);
    const size_t n = b ? Notify::encodeConfig(c, b, Notify::CONFIG_BYTES) : 0;
    File f;
    if (n && FileSystem::mounted())
    {
        f = LittleFS.open(TMP_PATH, "w");
    }
    if (!f)
    {
        if (b)
        {
            memset(b, 0, Notify::CONFIG_BYTES);
            free(b);
        }
        return false;
    }
    const size_t w = f.write(b, n);
    f.close();
    memset(b, 0, Notify::CONFIG_BYTES); // the passwords
    free(b);
    File check = LittleFS.open(TMP_PATH, "r");
    const size_t onFlash = check ? check.size() : 0;
    if (check)
    {
        check.close();
    }
    if (w != n || onFlash != n)
    {
        LittleFS.remove(TMP_PATH);
        return false;
    }
    if (!LittleFS.rename(TMP_PATH, FILE_PATH))
    {
        // The fallback leaves a moment without /notify.bin: an old copy set
        // aside before must not be taken back at a boot in that moment (it
        // would bring old settings - and secrets - back); without either
        // file the channels start off
        LittleFS.remove(CORRUPT_PATH);
        LittleFS.remove(FILE_PATH);
        if (!LittleFS.rename(TMP_PATH, FILE_PATH))
        {
            return false;
        }
    }
    return true;
}

void applyWanted(const Notify::Config &c)
{
    Notify::HttpUrl u;
    const bool wh = c.whEnabled && !Notify::parseUrl(c.url, u) && c.secret[0];
    const uint8_t channels = (uint8_t)((wh ? 1 : 0) | (c.smtpEnabled ? 2 : 0));
    const uint8_t classes[Notify::CHANNELS] = {c.whEvents, c.smtpEvents};
    StoreTask::setNotifyWanted(channels, classes);
}

// --- sockets ---------------------------------------------------------------------------------

struct Conn
{
    int fd = -1;
    TlsClient::Session *tls = nullptr; // https: the session over fd
    // a small receive buffer for the reply lines
    char rx[256];
    size_t rxLen = 0, rxPos = 0;
    ~Conn() { close(); }
    void close()
    {
        if (tls)
        {
            delete tls; // close_notify, every buffer freed
            tls = nullptr;
        }
        if (fd >= 0)
        {
            lwip_close(fd);
            fd = -1;
        }
    }
};

void setTimeouts(int fd, uint32_t ms)
{
    struct timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    lwip_setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    lwip_setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

// The heap before the connection (set by connectTo) and the drop seen
// right after the request went out (its segments still in lwIP)
size_t freeBefore_ = 0;
void noteConnCost()
{
    const size_t now = HeapGuard::usable().free;
    if (freeBefore_ > now && freeBefore_ - now > connCost_)
    {
        connCost_ = (uint32_t)(freeBefore_ - now);
    }
}

// Connects with a timeout; false = err holds why. A host name is resolved
// by lwIP's DNS client, which has no timeout of its own (its retries can
// take tens of seconds with a dead server): it stalls only this task -
// configure IP addresses where possible (docs/api.md)
bool connectTo(Conn &c, const char *host, uint16_t port, char *err, size_t cap)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    freeBefore_ = HeapGuard::usable().free;
    uint8_t ip[4];
    if (Notify::parseIpv4(host, ip))
    {
        memcpy(&a.sin_addr.s_addr, ip, 4);
    }
    else
    {
        struct addrinfo hints;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        struct addrinfo *res = nullptr;
        if (lwip_getaddrinfo(host, nullptr, &hints, &res) != 0 || !res)
        {
            snprintf(err, cap, "DNS: %s not found", host);
            return false;
        }
        a.sin_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
        lwip_freeaddrinfo(res);
    }
    c.fd = lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c.fd < 0)
    {
        snprintf(err, cap, "no socket (errno %d)", errno);
        return false;
    }
    const int fl = lwip_fcntl(c.fd, F_GETFL, 0);
    lwip_fcntl(c.fd, F_SETFL, fl | O_NONBLOCK);
    int r = lwip_connect(c.fd, (struct sockaddr *)&a, sizeof(a));
    if (r < 0 && errno != EINPROGRESS)
    {
        snprintf(err, cap, "connect failed (errno %d)", errno);
        c.close();
        return false;
    }
    if (r < 0)
    {
        fd_set w;
        FD_ZERO(&w);
        FD_SET(c.fd, &w);
        struct timeval tv;
        tv.tv_sec = CONNECT_MS / 1000;
        tv.tv_usec = 0;
        r = lwip_select(c.fd + 1, nullptr, &w, nullptr, &tv);
        if (r <= 0)
        {
            snprintf(err, cap, r == 0 ? "connect timeout (%u s)" : "connect failed", (unsigned)(CONNECT_MS / 1000));
            c.close();
            return false;
        }
        int soErr = 0;
        socklen_t len = sizeof(soErr);
        lwip_getsockopt(c.fd, SOL_SOCKET, SO_ERROR, &soErr, &len);
        if (soErr)
        {
            snprintf(err, cap, soErr == ECONNREFUSED ? "connection refused" : "connect failed (error %d)", soErr);
            c.close();
            return false;
        }
    }
    lwip_fcntl(c.fd, F_SETFL, fl & ~O_NONBLOCK);
    int one = 1;
    lwip_setsockopt(c.fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return true;
}

bool sendAll(Conn &c, const char *d, size_t n, uint32_t timeoutMs)
{
    if (c.tls)
    {
        return c.tls->writeAll(d, n, millis() + timeoutMs);
    }
    setTimeouts(c.fd, timeoutMs);
    const uint32_t t0 = millis();
    while (n)
    {
        const int w = lwip_send(c.fd, d, n, 0);
        if (w <= 0 || millis() - t0 > timeoutMs)
        {
            return false;
        }
        d += w;
        n -= (size_t)w;
    }
    return true;
}

// One line (without CRLF) into out; false = timeout / closed / too long
bool readLine(Conn &c, char *out, size_t cap, size_t &n, uint32_t deadlineMs)
{
    n = 0;
    if (!c.tls)
    {
        setTimeouts(c.fd, 1000);
    }
    for (;;)
    {
        if (c.rxPos == c.rxLen)
        {
            if ((int32_t)(millis() - deadlineMs) >= 0)
            {
                return false;
            }
            if (c.tls)
            {
                const int r = c.tls->read(c.rx, sizeof(c.rx), 0);
                if (r == -2)
                {
                    continue; // the 250 ms slice; the deadline decides
                }
                if (r <= 0)
                {
                    return false; // closed / error
                }
                c.rxLen = (size_t)r;
                c.rxPos = 0;
                continue;
            }
            const int r = lwip_recv(c.fd, c.rx, sizeof(c.rx), 0);
            if (r == 0)
            {
                return false; // closed
            }
            if (r < 0)
            {
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                {
                    continue; // the 1 s slice; the deadline decides
                }
                return false;
            }
            c.rxLen = (size_t)r;
            c.rxPos = 0;
        }
        const char ch = c.rx[c.rxPos++];
        if (ch == '\n')
        {
            if (n && out[n - 1] == '\r')
            {
                n--;
            }
            out[n] = '\0';
            return true;
        }
        if (n + 1 >= cap)
        {
            return false; // longer than any line we accept
        }
        out[n++] = ch;
    }
}

// --- webhook ----------------------------------------------------------------------------------

// httpPost() / the SMTP dialogue: not now, a deferral (no failure counted):
// no TLS session fits the heap, or a verified mode waits for a valid clock
constexpr int HELD_TLS = -1;
constexpr int HELD_CLOCK = -2;
// httpPost() with handshakeOnly: the handshake passed (nothing was sent)
constexpr int HANDSHAKE_OK = 1;

#if defined(SMSGW_BENCH_TESTS)
// Bench: runs of N sends with the configured settings (/diag/bench/tls)
namespace bench
{
std::mutex mtx;
char url[Notify::URL_MAX + 1] = ""; // a run's URL ("" = the webhook's); the TLS settings are the webhook's
std::atomic<bool> wanted{false}, running{false}, stop{false};
uint32_t count = 0, gapMs = 0;
bool hsOnly = false;
std::atomic<bool> noGate{false}; // a run measures past the TLS admission

struct Agg
{
    uint32_t runs = 0, ok = 0, failed = 0, held = 0, done = 0;
    uint32_t minFree = UINT32_MAX, minLargestHs = UINT32_MAX, maxUse = 0, maxTlsPeak = 0, maxTlsLeft = 0;
    uint32_t phMinFree[TlsClient::P_COUNT], phMinLargest[TlsClient::P_COUNT];
    uint32_t hsMin = UINT32_MAX, hsMax = 0, hsSum = 0, hsN = 0;
    uint32_t totalMax = 0;
    uint32_t beforeFree = 0, beforeLargest = 0, afterFree = 0, afterLargest = 0;
    uint32_t stackBefore = 0, stackAfter = 0;
    bool datesChecked = false;
    char lastErr[96] = "";
    char mode[48] = "";
    char cipher[64] = "";
    int lastStatus = 0;
    TlsClient::Stats first, last;
};
Agg agg;
TlsClient::Stats real; // the last real delivery's phases
} // namespace bench
#endif

// The stored CA of a channel (Notify::Config TlsSettings::caLen)
const char *caPath(uint8_t channel)
{
    return channel == Notify::CH_WEBHOOK ? CA_WEBHOOK : CA_SMTP;
}

// The channel's CA file into a NUL-terminated heap copy (freed by the
// caller after the handshake: mbedTLS keeps its own parsed copy); nullptr =
// err says why. The length is the file's own (TlsSettings::caLen says only
// that one was stored: a power loss between the file and the settings
// cannot make them disagree); the content is checked again (fail closed)
char *loadCa(uint8_t channel, const Notify::TlsSettings &t, char *err, size_t cap)
{
    (void)t;
    File f = FileSystem::mounted() ? LittleFS.open(caPath(channel), "r") : File();
    const size_t size = f ? f.size() : 0;
    char *b = size && size <= Notify::CA_PEM_MAX ? (char *)malloc(size + 1) : nullptr;
    const size_t n = f && b ? f.read((uint8_t *)b, size) : 0;
    if (f)
    {
        f.close();
    }
    if (!b || n != size || Notify::checkPem(b, n))
    {
        free(b);
        snprintf(err, cap, size && size <= Notify::CA_PEM_MAX && !b ? "TLS: no memory for the CA certificate"
                                                                   : "TLS: the stored CA certificate is missing or damaged - upload it again");
        return nullptr;
    }
    b[n] = '\0';
    return b;
}

// Before a TLS connection of a channel: the clock rule and the heap
// admission. 0 = go on, else HELD_CLOCK / HELD_TLS with err set
int tlsHold(Notify::TlsMode mode, char *err, size_t cap)
{
    if (Notify::needsClock(mode) && !epochNow())
    {
        snprintf(err, cap, "held: waiting for a valid clock (certificate dates)");
        return HELD_CLOCK;
    }
    bool gate = true;
#if defined(SMSGW_BENCH_TESTS)
    gate = !(bench::running && bench::noGate);
#endif
    if (gate && !HeapGuard::tlsFits(HeapGuard::tlsHeap()))
    {
        snprintf(err, cap, "held: not enough memory for a TLS session (%lu B free)",
                 (unsigned long)HeapGuard::tlsHeap().free);
        return HELD_TLS;
    }
    HeapGuard::tlsHandshaken() = false;
    HeapGuard::tlsStartFree() = (uint32_t)HeapGuard::usable().free; // cleared by tlsDone()
    HeapGuard::tlsSessionTask() = (void *)xTaskGetCurrentTaskHandle(); // the session floor applies to this task
    return 0;
}

void tlsDone()
{
    HeapGuard::tlsSessionTask() = nullptr;
    HeapGuard::tlsStartFree() = 0;
    HeapGuard::tlsHandshaken() = false;
}

// Starts TLS on the connected socket of c for a channel's settings
bool tlsStart(Conn &c, uint8_t channel, const Notify::TlsSettings &t, Notify::TlsMode mode, const char *host,
              TlsClient::Meter *m, char *err, size_t cap)
{
    if (const char *e = Notify::startTlsGuard(c.rxLen - c.rxPos))
    {
        // STARTTLS: bytes the server sent after its 220 would be read as if
        // they came through TLS (injection, RFC 3207 5)
        snprintf(err, cap, "%s", e);
        return false;
    }
    TlsClient::Params p;
    p.mode = mode;
    p.host = host;
    p.pin = t.pin;
    char *ca = nullptr;
    if (mode == Notify::TlsMode::CaPem)
    {
        ca = loadCa(channel, t, err, cap);
        if (!ca)
        {
            return false;
        }
        p.caPem = ca;
    }
    c.tls = new (std::nothrow) TlsClient::Session();
    const bool ok = c.tls && c.tls->begin(c.fd, p, m, err, cap);
    // the session's growth from here: one record (HeapGuard::tlsGrowth)
    HeapGuard::tlsHandshaken() = ok;
    if (!c.tls)
    {
        snprintf(err, cap, "TLS: no memory");
    }
    if (ca)
    {
        memset(ca, 0, strlen(ca));
        free(ca);
    }
    return ok;
}

Notify::TlsMode urlMode(const char *url)
{
    Notify::HttpUrl u;
    if (Notify::parseUrl(url, u))
    {
        return Notify::TlsMode::None;
    }
    return Notify::tlsMode(u.tls, (Notify::TlsVerify)my_.whTls.verify);
}

// One POST on the connection c (closed by the caller); m = the bench meter
int httpPostOn(Conn &c, const Notify::HttpUrl &u, const char *secret, const char *data, size_t len, char *err,
               size_t cap, TlsClient::Meter *m, bool handshakeOnly)
{
    const Notify::TlsMode mode = Notify::tlsMode(u.tls, (Notify::TlsVerify)my_.whTls.verify);
    if (u.tls)
    {
        if (const int h = tlsHold(mode, err, cap))
        {
            return h;
        }
    }
    const uint32_t t0 = millis();
    if (!connectTo(c, u.host, u.port, err, cap))
    {
        return 0;
    }
    if (m)
    {
        m->stats()->connectMs = millis() - t0;
    }
    if (u.tls && !tlsStart(c, Notify::CH_WEBHOOK, my_.whTls, mode, u.host, m, err, cap))
    {
        return 0;
    }
    else if (m)
    {
        m->mark(TlsClient::P_CREATED);
        m->mark(TlsClient::P_HANDSHAKE);
        m->mark(TlsClient::P_HANDSHAKEN);
    }
    if (handshakeOnly)
    {
        return HANDSHAKE_OK;
    }
    const uint32_t epoch = epochNow();
    char ts[12];
    snprintf(ts, sizeof(ts), "%lu", (unsigned long)epoch);
    char sig[65];
    {
        Notify::HmacSha256 h((const uint8_t *)secret, strlen(secret));
        h.update(ts);
        h.update(".");
        h.update(data, len);
        if (!h.finishHex(sig))
        {
            snprintf(err, cap, "signature failed (hash engine)");
            return 0;
        }
    }
    // The request head on the heap for this send only (it holds the extra
    // headers' values: wiped and freed on every path). The fixed headers
    // with the longest URL take at most 482 B, the extra headers at most
    // HEADERS_BYTES_MAX + 4 B each: 756 B in all
    constexpr size_t HEAD_MAX = 1024;
    struct Head
    {
        char *p = (char *)malloc(HEAD_MAX);
        ~Head()
        {
            if (p)
            {
                memset(p, 0, HEAD_MAX);
                free(p);
            }
        }
    } hb;
    if (!hb.p)
    {
        snprintf(err, cap, "no memory for the request");
        return 0;
    }
    char *head = hb.p;
    char hostHdr[80];
    if (u.port == (u.tls ? 443 : 80))
    {
        snprintf(hostHdr, sizeof(hostHdr), "%s", u.host);
    }
    else
    {
        snprintf(hostHdr, sizeof(hostHdr), "%s:%u", u.host, (unsigned)u.port);
    }
    int hn = snprintf(head, HEAD_MAX,
                      "POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: sms-gateway/" FIRMWARE_VERSION
                      "\r\nContent-Type: application/json\r\nContent-Length: %u\r\nX-Timestamp: %s\r\n"
                      "X-Signature: %s\r\n%sConnection: close\r\n",
                      u.path, hostHdr, (unsigned)len, ts, sig, epoch ? "" : "X-Time-Valid: false\r\n");
    // The extra headers (validated when saved: tokens, printable values)
    for (const Notify::HttpHeader &x : my_.headers)
    {
        if (hn > 0 && (size_t)hn < HEAD_MAX && x.name[0])
        {
            hn += snprintf(head + hn, HEAD_MAX - (size_t)hn, "%s: %s\r\n", x.name, x.value);
        }
    }
    if (hn > 0 && (size_t)hn < HEAD_MAX)
    {
        hn += snprintf(head + hn, HEAD_MAX - (size_t)hn, "\r\n");
    }
    if (hn <= 0 || (size_t)hn >= HEAD_MAX)
    {
        snprintf(err, cap, "request header too long");
        return 0;
    }
    const bool sent = sendAll(c, head, (size_t)hn, HTTP_SEND_MS) && sendAll(c, data, len, HTTP_SEND_MS);
    noteConnCost();
    if (m)
    {
        m->mark(TlsClient::P_REQUEST);
    }
    if (!sent)
    {
        snprintf(err, cap, "send failed / timeout");
        return 0;
    }
    char line[128];
    size_t n = 0;
    if (!readLine(c, line, sizeof(line), n, millis() + HTTP_RESPONSE_MS))
    {
        snprintf(err, cap, "no response within %u s", (unsigned)(HTTP_RESPONSE_MS / 1000));
        return 0;
    }
    if (m)
    {
        m->mark(TlsClient::P_RESPONSE);
    }
    // "HTTP/1.1 200 OK"
    int status = 0;
    if (strncmp(line, "HTTP/1.", 7) != 0 || n < 12 || sscanf(line + 9, "%3d", &status) != 1 || status < 100 ||
        status > 599)
    {
        snprintf(err, cap, "not an HTTP response");
        return 0;
    }
    if (status >= 300 && status < 400)
    {
        snprintf(err, cap, "HTTP %d: redirects are not followed", status);
    }
    else if (status >= 300)
    {
        snprintf(err, cap, "HTTP %d", status);
    }
    return status; // the rest of the response is not read (Connection: close)
}

// POSTs the body; returns the HTTP status (0 = no answer: err says why;
// HELD_TLS = not now: no memory for TLS). st = the phases (bench)
int httpPost(const Notify::HttpUrl &u, const char *secret, const char *data, size_t len, char *err, size_t cap,
             TlsClient::Stats *st = nullptr, bool handshakeOnly = false)
{
#if defined(SMSGW_BENCH_TESTS)
    if (!st)
    {
        st = &bench::real;
    }
#endif
    TlsClient::Meter meter(st);
    TlsClient::Meter *m = st ? &meter : nullptr;
    const uint32_t t0 = millis();
    const uint32_t held0 = TlsClient::tlsHeld();
    if (m)
    {
        *st = TlsClient::Stats();
        TlsClient::resetPeak();
        m->start();
    }
    int status;
    {
        Conn c;
        status = httpPostOn(c, u, secret, data, len, err, cap, m, handshakeOnly);
    } // every buffer of the connection and the session freed here
    tlsDone();
    if (m)
    {
        m->mark(TlsClient::P_FREED);
        m->stop();
        st->totalMs = millis() - t0;
        st->tlsPeak = TlsClient::tlsPeak() - held0;
        const uint32_t h = TlsClient::tlsHeld();
        st->tlsLeft = h > held0 ? h - held0 : 0;
    }
    return status;
}

// --- StoreTask jobs ---------------------------------------------------------------------------

bool runJob()
{
    if (!StoreTask::submitNotify(&job_))
    {
        return false;
    }
    const uint32_t t0 = millis();
    while (job_.state.load(std::memory_order_acquire) != StoreTask::NotifyJob::DONE)
    {
        if (millis() - t0 > JOB_WAIT_MS)
        {
            // The StoreTask is busy (a long store job): it finishes the job
            // later; wait for it before the buffer is touched again
            while (job_.state.load(std::memory_order_acquire) != StoreTask::NotifyJob::DONE)
            {
                vTaskDelay(pdMS_TO_TICKS(50));
            }
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(5));
    }
    job_.state.store(StoreTask::NotifyJob::FREE);
    return true;
}

// The channel is done with every event below next (delivered / given up / passed over)
bool moveCursor(uint8_t c, uint32_t next)
{
    job_.kind = StoreTask::NotifyJob::Kind::Done;
    job_.channel = c;
    job_.next = next;
    if (!runJob())
    {
        return false;
    }
    ch_[c].backlog = job_.backlog;
    if (!job_.ok)
    {
        snprintf(ch_[c].lastError, sizeof(ch_[c].lastError), "storage: the cursor was not saved (retried)");
    }
    return job_.ok;
}

void failed(uint8_t c, const char *why, int status, uint32_t events)
{
    Chan &x = ch_[c];
    x.failed++;
    x.lastStatus = status;
    snprintf(x.lastError, sizeof(x.lastError), "%s", why);
    const uint32_t d = x.backoff.fail(upS());
    if (x.backoff.failures() == 1 || x.backoff.failures() % 10 == 0)
    {
        log_->logf(LogLevel::WARNING, "Notify: %s failed (%s) - %lu event(s) retried in %lu s",
                   Notify::channelName(c), why, (unsigned long)events, (unsigned long)d);
    }
    setState(c, "retrying in %lu s", d);
}

void delivered(uint8_t c, uint32_t events, int status)
{
    Chan &x = ch_[c];
    x.delivered += events;
    x.lastStatus = status;
    x.lastOk = epochNow();
    x.lastOkUp = upS();
    x.lastError[0] = '\0';
    if (x.backoff.failures())
    {
        log_->logf(LogLevel::INFO, "Notify: %s delivered again after %lu failed attempt(s)", Notify::channelName(c),
                   (unsigned long)x.backoff.failures());
    }
    x.backoff.reset();
}

// Before a pass that sends: the access point / the heap may hold it (a
// deferral, no failure counted); then the body buffer. false = held
bool admit(uint8_t c)
{
    if (uplink && uplink->isApActive())
    {
        setState(c, "held: the access point is running");
        heapHolds_++;
        return false;
    }
    if (!body_)
    {
        const HeapGuard::Heap h = HeapGuard::usable();
        if (h.free < MIN_FREE + BODY_BUFFER || h.largest < MIN_BLOCK)
        {
            setState(c, "held: low memory (%lu B free)", (uint32_t)h.free);
            heapHolds_++;
            return false;
        }
        body_ = (char *)malloc(BODY_BUFFER);
        if (!body_)
        {
            setState(c, "held: low memory");
            heapHolds_++;
            return false;
        }
    }
    else if (HeapGuard::usable().free < MIN_FREE)
    {
        setState(c, "held: low memory (%lu B free)", (uint32_t)HeapGuard::usable().free);
        heapHolds_++;
        return false;
    }
    return true;
}

void releaseBody()
{
    if (body_)
    {
        memset(body_, 0, BODY_BUFFER); // SMS texts
        free(body_);
        body_ = nullptr;
    }
}

// One webhook batch. true = it did something
bool webhookStep()
{
    const uint8_t c = Notify::CH_WEBHOOK;
    Chan &x = ch_[c];
    Notify::HttpUrl u;
    if (Notify::parseUrl(my_.url, u))
    {
        setState(c, "invalid URL");
        return false;
    }
    if (!x.backoff.due(upS()))
    {
        setState(c, "retrying in %lu s", x.backoff.waitS(upS()));
        return false;
    }
    if (storeView().backlog[c] == 0)
    {
        setState(c, "idle");
        return false;
    }
    if (Notify::needsClock(Notify::tlsMode(u.tls, (Notify::TlsVerify)my_.whTls.verify)) && !epochNow())
    {
        // the clock rule (design 5.5): no failure counted, the events wait
        setState(c, "held: waiting for a valid clock (certificate dates)");
        heapHolds_++;
        return false;
    }
    if (!admit(c))
    {
        return false;
    }
    job_.kind = StoreTask::NotifyJob::Kind::Batch;
    job_.channel = c;
    job_.batch = Notify::BatchReq();
    job_.batch.classes = my_.whEvents;
    job_.buf = body_;
    job_.cap = BODY_BUFFER;
    if (!runJob())
    {
        return false;
    }
    const Notify::BatchRes r = job_.batchRes;
    x.backlog = job_.backlog;
    if (r.events == 0)
    {
        if (r.next > job_.cursor)
        {
            return moveCursor(c, r.next); // only filtered events
        }
        setState(c, "idle");
        return false;
    }
    setState(c, "sending");
    lastBatchEvents_ = r.events;
    largestBody_ = r.len > largestBody_ ? r.len : largestBody_;
    char err[96] = "";
    const int status = httpPost(u, my_.secret, body_, r.len, err, sizeof(err));
    if (status == HELD_TLS || status == HELD_CLOCK)
    {
        snprintf(x.state, sizeof(x.state), status == HELD_TLS ? "held: low memory for TLS" : "held: no valid clock");
        heapHolds_++;
        moveCursor(c, 0); // only clears the in-flight mark
        return false;
    }
    if (status >= 200 && status < 300)
    {
        delivered(c, r.events, status);
        moveCursor(c, r.next);
        lastHeartbeatUp_ = upS();
        setState(c, "idle");
        return true;
    }
    if (x.backoff.expired(upS()))
    {
        x.givenUp += r.events;
        log_->logf(LogLevel::ERROR, "Notify: webhook gave up %u event(s) (ids up to %lu) after 24 h of failures (%s)",
                   (unsigned)r.events, (unsigned long)r.lastId, err);
        moveCursor(c, r.next);
        x.backoff.reset();
        x.backoff.fail(upS()); // the next batch is tried after the first step, not at once
        return true;
    }
    failed(c, err, status, r.events);
    moveCursor(c, 0); // only clears the in-flight mark (the cursor never moves back)
    return true;
}

bool sendHeartbeatOrTest(Notify::Ev type, char *result, size_t cap)
{
    Notify::HttpUrl u;
    if (const char *e = Notify::parseUrl(my_.url, u))
    {
        snprintf(result, cap, "%s", e);
        return false;
    }
    const StoreTask::View &sv = storeView();
    Notify::Header h;
    h.instance = sv.st.instanceId;
    h.fw = FIRMWARE_VERSION;
    Notify::SysState sys; // the heartbeat says little: uptime, backlog, the modem in short
    static Modem::Status m; // off the stack
    m = Modem::status();
    sys.modemState = Modem::stateName(m.state);
    sys.canSend = m.state == Modem::State::Ready && m.sendReady;
    sys.sim = m.sim;
    sys.op = m.op;
    Store::Clock c;
    c.epoch = epochNow();
    c.uptimeS = upS();
    if (!admit(Notify::CH_WEBHOOK))
    {
        snprintf(result, cap, "held (access point / memory) - try again later");
        return false;
    }
    const size_t n = Notify::renderLocal(type, h, sys, c, upS(), sv.backlog[0], body_, BODY_BUFFER);
    char err[96] = "";
    const int status = n ? httpPost(u, my_.secret, body_, n, err, sizeof(err)) : 0;
    if (status >= 200 && status < 300)
    {
        snprintf(result, cap, "delivered (HTTP %d)", status);
        return true;
    }
    if (status == HELD_TLS || status == HELD_CLOCK)
    {
        heapHolds_++;
    }
    snprintf(result, cap, "%s", err[0] ? err : "failed");
    return false;
}


#if defined(SMSGW_BENCH_TESTS)
// Payload runs only to a private IPv4 address (the bench receivers on the
// LAN); a handshake-only run may go anywhere (nothing is sent)
bool privateHost(const char *host)
{
    uint8_t ip[4];
    if (!Notify::parseIpv4(host, ip))
    {
        return false;
    }
    return ip[0] == 10 || ip[0] == 127 || (ip[0] == 172 && (ip[1] & 0xF0) == 16) || (ip[0] == 192 && ip[1] == 168);
}

void benchRun()
{
    using namespace bench;
    Agg &a = agg;
    a = Agg();
    for (uint8_t p = 0; p < TlsClient::P_COUNT; p++)
    {
        a.phMinFree[p] = UINT32_MAX;
        a.phMinLargest[p] = UINT32_MAX;
    }
    Notify::HttpUrl u;
    char urlCopy[Notify::URL_MAX + 1];
    {
        std::lock_guard<std::mutex> l(mtx);
        snprintf(urlCopy, sizeof(urlCopy), "%s", url[0] ? url : my_.url);
    }
    if (const char *e = Notify::parseUrl(urlCopy, u))
    {
        snprintf(a.lastErr, sizeof(a.lastErr), "%s", e);
        running = false;
        return;
    }
    if (!hsOnly && !privateHost(u.host))
    {
        snprintf(a.lastErr, sizeof(a.lastErr), "payload runs go only to a private IPv4 address");
        running = false;
        return;
    }
    snprintf(a.mode, sizeof(a.mode), "%s", Notify::tlsModeName(urlMode(urlCopy)));
    const StoreTask::View &sv = storeView();
    Notify::Header h;
    h.instance = sv.st.instanceId;
    h.fw = FIRMWARE_VERSION;
    Notify::SysState sys;
    sys.modemState = "bench";
    Store::Clock clk;
    clk.epoch = epochNow();
    clk.uptimeS = upS();
    a.stackBefore = uxTaskGetStackHighWaterMark(nullptr);
    const HeapGuard::Heap h0 = HeapGuard::usable();
    a.beforeFree = (uint32_t)h0.free;
    a.beforeLargest = (uint32_t)h0.largest;
    if (!hsOnly && !admit(Notify::CH_WEBHOOK))
    {
        snprintf(a.lastErr, sizeof(a.lastErr), "held (access point / memory)");
        running = false;
        return;
    }
    const size_t n = hsOnly ? 0 : Notify::renderLocal(Notify::Ev::Test, h, sys, clk, upS(), 0, body_, BODY_BUFFER);
    const char *secret = my_.secret; // the receiver verifies it like a real delivery
    for (uint32_t i = 0; i < count && !stop; i++)
    {
        TlsClient::Stats st;
        char err[96] = "";
        const int status = httpPost(u, secret, body_, n, err, sizeof(err), &st, hsOnly);
        a.runs++;
        a.lastStatus = status;
        if (status == HELD_TLS || status == HELD_CLOCK)
        {
            a.held++;
        }
        else if ((hsOnly && status == HANDSHAKE_OK) || (status >= 200 && status < 300))
        {
            a.ok++;
            a.hsMin = st.handshakeMs < a.hsMin ? st.handshakeMs : a.hsMin;
            a.hsMax = st.handshakeMs > a.hsMax ? st.handshakeMs : a.hsMax;
            a.hsSum += st.handshakeMs;
            a.hsN++;
            a.datesChecked = st.datesChecked;
            if (st.cipher && st.cipher[0])
            {
                snprintf(a.cipher, sizeof(a.cipher), "%s", st.cipher);
            }
        }
        else
        {
            a.failed++;
            snprintf(a.lastErr, sizeof(a.lastErr), "%s", err[0] ? err : "failed");
        }
        if (status != HELD_TLS && status != HELD_CLOCK)
        {
            const uint32_t before = st.ph[TlsClient::P_BEFORE].free;
            for (uint8_t p = 0; p < TlsClient::P_COUNT; p++)
            {
                const TlsClient::Phase &x = st.ph[p];
                if (!x.free)
                {
                    continue; // not reached (a handshake-only run, a failure)
                }
                a.phMinFree[p] = x.min < a.phMinFree[p] ? x.min : a.phMinFree[p];
                a.phMinLargest[p] = x.largest < a.phMinLargest[p] ? x.largest : a.phMinLargest[p];
                a.minFree = x.min < a.minFree ? x.min : a.minFree;
                if (before > x.min && before - x.min > a.maxUse)
                {
                    a.maxUse = before - x.min;
                }
            }
            a.minLargestHs = st.ph[TlsClient::P_HANDSHAKE].largest < a.minLargestHs
                                 ? st.ph[TlsClient::P_HANDSHAKE].largest
                                 : a.minLargestHs;
            a.maxTlsPeak = st.tlsPeak > a.maxTlsPeak ? st.tlsPeak : a.maxTlsPeak;
            a.maxTlsLeft = st.tlsLeft > a.maxTlsLeft ? st.tlsLeft : a.maxTlsLeft;
            a.totalMax = st.totalMs > a.totalMax ? st.totalMs : a.totalMax;
            if (a.runs == 1)
            {
                a.first = st;
            }
            a.last = st;
        }
        a.done = i + 1;
        if (gapMs)
        {
            vTaskDelay(pdMS_TO_TICKS(gapMs));
        }
        else
        {
            vTaskDelay(1);
        }
    }
    releaseBody();
    vTaskDelay(pdMS_TO_TICKS(200)); // lwIP's closing PCBs (TIME_WAIT is not held: the server closes)
    const HeapGuard::Heap h1 = HeapGuard::usable();
    a.afterFree = (uint32_t)h1.free;
    a.afterLargest = (uint32_t)h1.largest;
    a.stackAfter = uxTaskGetStackHighWaterMark(nullptr);
    running = false;
}
#endif

// --- e-mail ---------------------------------------------------------------------------------

// The SMTP dialogue for one prepared message in body_ (len bytes)
Notify::SmtpSession::Outcome smtpDialogue(Conn &c, size_t len, Notify::SmtpSession &s, char *err, size_t cap,
                                          bool &held);

// The SMTP dialogue for one prepared message in body_ (len bytes); held =
// not now (no TLS session fits, or a verified TLS mode waits for the clock):
// a deferral, no failure counted
Notify::SmtpSession::Outcome smtpSend(size_t len, Notify::SmtpSession &s, char *err, size_t cap, bool &held)
{
    held = false;
    Notify::SmtpSession::Outcome o;
    {
        Conn c;
        o = smtpDialogue(c, len, s, err, cap, held);
    } // every buffer of the connection and the TLS session freed here
    tlsDone();
    return o;
}

Notify::SmtpSession::Outcome smtpDialogue(Conn &c, size_t len, Notify::SmtpSession &s, char *err, size_t cap,
                                          bool &held)
{
    const char *rc[Notify::RCPT_MAX];
    size_t nr = 0;
    for (const auto &a : my_.rcpt)
    {
        if (a[0])
        {
            rc[nr++] = a;
        }
    }
    Notify::SmtpJob j;
    j.ehlo = my_.ehlo;
    j.from = my_.from;
    j.rcpt = rc;
    j.rcptCount = nr;
    j.user = my_.user;
    j.pass = my_.pass;
    const Notify::SmtpSecurity sec = (Notify::SmtpSecurity)my_.smtpSec;
    j.startTls = sec == Notify::SmtpSecurity::StartTls;
    j.tls = sec == Notify::SmtpSecurity::Smtps;
    j.authPlain = my_.authPlain;
    s.begin(j);
    const Notify::TlsMode mode = Notify::tlsMode(sec != Notify::SmtpSecurity::Plain,
                                                 (Notify::TlsVerify)my_.smtpTls.verify);
    if (mode != Notify::TlsMode::None)
    {
        if (tlsHold(mode, err, cap))
        {
            held = true;
            s.ioFailed(err);
            return s.outcome();
        }
    }
    if (!connectTo(c, my_.host, my_.port, err, cap) ||
        (j.tls && !tlsStart(c, Notify::CH_SMTP, my_.smtpTls, mode, my_.host, nullptr, err, cap)))
    {
        s.ioFailed(err);
        return s.outcome();
    }
    static char line[Notify::SmtpReply::REPLY_LINE_MAX + 2]; // this task only
    for (;;)
    {
        Notify::SmtpReply r;
        r.reset();
        Notify::SmtpReply::Feed f = Notify::SmtpReply::Feed::More;
        const uint32_t deadline = millis() + SMTP_STEP_MS;
        while (f == Notify::SmtpReply::Feed::More)
        {
            size_t n = 0;
            if (!readLine(c, line, sizeof(line), n, deadline))
            {
                snprintf(err, cap, "SMTP %s: no reply (timeout / closed)", Notify::smtpStepName(s.step()));
                s.ioFailed(err);
                return s.outcome();
            }
            f = r.feed(line, n);
        }
        if (f == Notify::SmtpReply::Feed::Bad)
        {
            snprintf(err, cap, "SMTP %s: malformed reply", Notify::smtpStepName(s.step()));
            s.ioFailed(err);
            return s.outcome();
        }
        Notify::SmtpSession::Act a = s.onReply(r);
        if (a == Notify::SmtpSession::Act::Close)
        {
            break;
        }
        if (a == Notify::SmtpSession::Act::StartTls)
        {
            // 220 to STARTTLS: the handshake on this connection, then EHLO again
            if (!tlsStart(c, Notify::CH_SMTP, my_.smtpTls, mode, my_.host, nullptr, err, cap))
            {
                s.ioFailed(err);
                return s.outcome();
            }
            a = s.tlsUp();
        }
        bool ok;
        if (a == Notify::SmtpSession::Act::SendBody)
        {
            // the message ends with CRLF (Mail.h): then the final "."
            ok = sendAll(c, body_, len, SMTP_STEP_MS) && sendAll(c, ".\r\n", 3, SMTP_STEP_MS);
            noteConnCost();
        }
        else
        {
            ok = sendAll(c, s.cmd(), strlen(s.cmd()), SMTP_STEP_MS);
        }
        if (!ok)
        {
            snprintf(err, cap, "SMTP %s: send failed", Notify::smtpStepName(s.step()));
            s.ioFailed(err);
            return s.outcome();
        }
    }
    if (s.outcome() != Notify::SmtpSession::Outcome::Delivered && s.failCode())
    {
        snprintf(err, cap, "SMTP %s: %d %s", Notify::smtpStepName(s.failStep()), s.failCode(), s.failText());
    }
    else if (s.outcome() != Notify::SmtpSession::Outcome::Delivered && s.failText()[0])
    {
        snprintf(err, cap, "SMTP %s: %s", Notify::smtpStepName(s.failStep()), s.failText());
    }
    else if (s.outcome() == Notify::SmtpSession::Outcome::Delivered && s.rejected())
    {
        snprintf(err, cap, "%u recipient(s) refused: %d %s", (unsigned)s.rejected(), s.failCode(), s.failText());
    }
    return s.outcome();
}

// The hourly limit's window reopened after events were skipped and none
// waits: one summary mail ("N notifications were not mailed")
bool summaryMail()
{
    const uint8_t c = Notify::CH_SMTP;
    Chan &x = ch_[c];
    Notify::Header h;
    h.instance = storeView().st.instanceId;
    h.fw = FIRMWARE_VERSION;
    Store::Clock clk;
    clk.epoch = epochNow();
    clk.uptimeS = upS();
    const size_t n = Notify::renderTestMail(my_, h, clk, ++mailSeq_, body_, BODY_BUFFER, x.pendingSkipped);
    if (!n)
    {
        x.pendingSkipped = 0;
        return false;
    }
    setState(c, "sending");
    char err[96] = "";
    Notify::SmtpSession s;
    bool held = false;
    const Notify::SmtpSession::Outcome o = smtpSend(n, s, err, sizeof(err), held);
    if (held)
    {
        snprintf(x.state, sizeof(x.state), "%.47s", err);
        heapHolds_++;
        return false;
    }
    if (o == Notify::SmtpSession::Outcome::Delivered)
    {
        mailLimit_.count(upS());
        delivered(c, 0, 250);
        x.pendingSkipped = 0;
        setState(c, "idle");
        return true;
    }
    // Given up like an event's mail: a 5xx for the mail itself
    // (not one of the session before the recipients, which is the
    // channel's), or 24 h of failures - the count is dropped, never mailed
    if (Notify::giveUpMail(o, s.failStep(), x.backoff.expired(upS())))
    {
        x.givenUp++;
        x.failed++;
        x.lastStatus = s.failCode();
        snprintf(x.lastError, sizeof(x.lastError), "%s", err[0] ? err : "summary mail failed");
        log_->logf(LogLevel::ERROR, "Notify: summary mail (%lu skipped) given up (%s)", (unsigned long)x.pendingSkipped,
                   x.lastError);
        x.pendingSkipped = 0;
        x.backoff.reset();
        setState(c, "idle");
        return true;
    }
    failed(c, err[0] ? err : "summary mail failed", s.failCode(), 0);
    return true;
}

bool smtpStep()
{
    const uint8_t c = Notify::CH_SMTP;
    Chan &x = ch_[c];
    if (!x.backoff.due(upS()))
    {
        setState(c, "retrying in %lu s", x.backoff.waitS(upS()));
        return false;
    }
    mailLimit_.setLimit(my_.ratePerHour);
    if (!mailLimit_.allows(upS()))
    {
        // Over the hourly limit: every waiting event is skipped at once
        // (counted; the next mail says how many), so the e-mail never holds
        // the shared queue - the webhook would lose events to drop-oldest
        if (storeView().backlog[c])
        {
            job_.kind = StoreTask::NotifyJob::Kind::Skip;
            job_.channel = c;
            job_.classes = my_.smtpEvents;
            if (!runJob())
            {
                return false;
            }
            x.backlog = job_.backlog;
            x.skipped += job_.skipped;
            x.pendingSkipped += job_.skipped;
        }
        setState(c, "hourly limit (%lu s left)", mailLimit_.resetInS(upS()));
        return false;
    }
    if (storeView().backlog[c] == 0 && !x.pendingSkipped)
    {
        setState(c, "idle");
        return false;
    }
    if (my_.smtpSec != (uint8_t)Notify::SmtpSecurity::Plain &&
        Notify::needsClock(Notify::tlsMode(true, (Notify::TlsVerify)my_.smtpTls.verify)) && !epochNow())
    {
        // the clock rule (design 5.5): no failure counted, the events wait
        setState(c, "held: waiting for a valid clock (certificate dates)");
        heapHolds_++;
        return false;
    }
    if (!admit(c))
    {
        return false;
    }
    if (storeView().backlog[c] == 0)
    {
        return summaryMail(); // the window reopened after skipped events
    }
    job_.kind = StoreTask::NotifyJob::Kind::Mail;
    job_.channel = c;
    job_.mail = Notify::MailReq();
    job_.mail.classes = my_.smtpEvents;
    job_.mail.cfg = &my_;
    job_.mail.skipped = x.pendingSkipped;
    job_.mail.uniq = ++mailSeq_ ^ (upS() << 8);
    job_.buf = body_;
    job_.cap = BODY_BUFFER;
    if (!runJob())
    {
        return false;
    }
    const Notify::MailRes r = job_.mailRes;
    x.backlog = job_.backlog;
    if (!r.len)
    {
        if (r.next > job_.cursor)
        {
            return moveCursor(c, r.next);
        }
        setState(c, "idle");
        return false;
    }
    setState(c, "sending");
    largestBody_ = r.len > largestBody_ ? r.len : largestBody_;
    char err[96] = "";
    Notify::SmtpSession s;
    bool held = false;
    const Notify::SmtpSession::Outcome o = smtpSend(r.len, s, err, sizeof(err), held);
    if (held)
    {
        snprintf(x.state, sizeof(x.state), "%.47s", err);
        heapHolds_++;
        moveCursor(c, 0); // only clears the in-flight mark
        return false;
    }
    if (o == Notify::SmtpSession::Outcome::Delivered)
    {
        mailLimit_.count(upS());
        delivered(c, 1, s.failCode() ? s.failCode() : 250);
        if (err[0])
        {
            snprintf(x.lastError, sizeof(x.lastError), "%s", err); // some recipients refused
        }
        x.pendingSkipped = 0;
        moveCursor(c, r.next);
        setState(c, "idle");
        return true;
    }
    // A 5xx before the recipients (greeting, EHLO, AUTH, MAIL FROM, no
    // AUTH offered) says nothing about this mail: the channel is failing
    // - retried with backoff, the events kept (24 h give-up)
    if (Notify::giveUpMail(o, s.failStep(), x.backoff.expired(upS())))
    {
        x.givenUp++;
        x.failed++;
        x.lastStatus = s.failCode();
        snprintf(x.lastError, sizeof(x.lastError), "%s", err);
        log_->logf(LogLevel::ERROR, "Notify: e-mail of event %lu given up (%s)", (unsigned long)r.eventId, err);
        moveCursor(c, r.next);
        x.backoff.reset();
        setState(c, "idle");
        return true;
    }
    failed(c, err, s.failCode(), 1);
    moveCursor(c, 0);
    return true;
}

void testMail(char *result, size_t cap)
{
    Notify::Header h;
    h.instance = storeView().st.instanceId;
    h.fw = FIRMWARE_VERSION;
    Store::Clock clk;
    clk.epoch = epochNow();
    clk.uptimeS = upS();
    if (!admit(Notify::CH_SMTP))
    {
        snprintf(result, cap, "held (access point / memory) - try again later");
        return;
    }
    const size_t n = Notify::renderTestMail(my_, h, clk, ++mailSeq_, body_, BODY_BUFFER);
    if (!n)
    {
        snprintf(result, cap, "the test mail could not be composed");
        return;
    }
    char err[96] = "";
    Notify::SmtpSession s;
    bool held = false;
    const Notify::SmtpSession::Outcome o = smtpSend(n, s, err, sizeof(err), held);
    if (held)
    {
        snprintf(result, cap, "%s - try again later", err);
    }
    else if (o == Notify::SmtpSession::Outcome::Delivered)
    {
        snprintf(result, cap, err[0] ? "delivered; %s" : "delivered%s", err);
    }
    else
    {
        snprintf(result, cap, "%s: %s", o == Notify::SmtpSession::Outcome::Permanent ? "refused" : "failed",
                 err[0] ? err : "?");
    }
}

// --- the task -------------------------------------------------------------------------------

void taskMain(void *)
{
    for (;;)
    {
        bool did = false;
        {
            std::lock_guard<std::mutex> l(cfgMtx_);
            if (pending_)
            {
                my_ = *pending_;
                memset(pending_, 0, sizeof(*pending_)); // the secret / password
                delete pending_;
                pending_ = nullptr;
                for (auto &x : ch_)
                {
                    x.backoff.reset(); // new settings: try at once
                }
            }
        }
        const bool online = uplink && uplink->isOnline();
        const bool storeOk = StoreTask::ready();
        for (uint8_t c = 0; c < Notify::CHANNELS; c++)
        {
            const bool en = c == Notify::CH_WEBHOOK ? my_.whEnabled : my_.smtpEnabled;
            if (testWanted_[c].exchange(false))
            {
                snprintf(ch_[c].test, sizeof(ch_[c].test), "sending ...");
                publish();
                char *t = ch_[c].test;
                const size_t cap = sizeof(ch_[c].test);
                if (!online)
                {
                    snprintf(t, cap, "no network");
                }
                else if (c == Notify::CH_WEBHOOK)
                {
                    sendHeartbeatOrTest(Notify::Ev::Test, t, cap);
                }
                else if (!my_.host[0] || !my_.from[0] || !my_.rcpt[0][0])
                {
                    snprintf(t, cap, "set the server, From and a recipient first");
                }
                else
                {
                    testMail(t, cap);
                }
                log_->logf(LogLevel::INFO, "Notify: test of the %s channel: %s", Notify::channelName(c), t);
                did = true;
            }
            if (!en)
            {
                setState(c, "disabled");
                continue;
            }
            if (!online)
            {
                setState(c, "no network");
                continue;
            }
            if (!storeOk)
            {
                setState(c, "waiting for the store");
                continue;
            }
            did = (c == Notify::CH_WEBHOOK ? webhookStep() : smtpStep()) || did;
        }
#if defined(SMSGW_BENCH_TESTS)
        if (bench::wanted.exchange(false))
        {
            benchRun();
            did = true;
        }
#endif
        // Heartbeat: the webhook delivered nothing for the interval
        if (online && my_.whEnabled && my_.heartbeatMin && ch_[0].backoff.due(upS()) &&
            upS() - lastHeartbeatUp_ >= (uint32_t)my_.heartbeatMin * 60)
        {
            char r[96];
            if (!sendHeartbeatOrTest(Notify::Ev::Heartbeat, r, sizeof(r)))
            {
                snprintf(ch_[0].lastError, sizeof(ch_[0].lastError), "heartbeat: %s", r);
            }
            lastHeartbeatUp_ = upS(); // not retried: the next one in an interval
        }
        releaseBody(); // the 4 kB only while something is sent
        publish();
        if (!did)
        {
            ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(IDLE_WAIT_MS));
        }
    }
}
} // namespace

// A settings file into out; false = not readable / not decodable (out
// unchanged); memory = false when no buffer could be had
static bool readSettings(const char *path, Notify::Config &out, bool &memory)
{
    File f = LittleFS.open(path, "r");
    uint8_t *b = (uint8_t *)calloc(1, Notify::CONFIG_BYTES); // setup only
    const size_t n = f && b ? f.read(b, Notify::CONFIG_BYTES) : 0;
    if (f)
    {
        f.close();
    }
    if (!b)
    {
        memory = false;
        return false;
    }
    const bool ok = Notify::decodeConfig(b, n, out);
    memset(b, 0, Notify::CONFIG_BYTES);
    free(b);
    return ok;
}

static void wipeSecrets(Notify::Config &c);

void begin(Logger &logger)
{
    log_ = &logger;
    for (auto &t : testWanted_)
    {
        t = false;
    }
    // Decoded straight into the task's copy (the task does not run yet; the
    // settings are ~1.8 kB - not on the setup stack twice)
    Notify::Config &c = my_;
    c = Notify::Config();
    const bool fs = FileSystem::mounted();
    bool binExists = fs && LittleFS.exists(FILE_PATH), corruptExists = fs && LittleFS.exists(CORRUPT_PATH);
    bool memory = true;
    const bool binDecodes = binExists && readSettings(FILE_PATH, c, memory);
    if (!memory)
    {
        c = Notify::Config();
        log_->error("Notify: no memory to read the settings - webhook and e-mail off until a restart");
    }
    bool corruptDecodes = false;
    bool corruptMemory = true;
    if (memory && corruptExists)
    {
        std::unique_ptr<Notify::Config> t(new (std::nothrow) Notify::Config);
        corruptDecodes = t && readSettings(CORRUPT_PATH, *t, corruptMemory);
        corruptMemory = corruptMemory && t;
        if (t)
        {
            wipeSecrets(*t);
        }
    }
    if (memory && !corruptMemory)
    {
        // the set-aside copy could not be read: the good /notify.bin stays in
        // use, the copy is left for the next boot (never taken back blindly)
        log_->warning("Notify: no memory to check /notify.bin.corrupt - left for the next boot");
    }
    else if (memory)
    {
        switch (Notify::settingsFiles(binExists, binDecodes, corruptExists, corruptDecodes))
        {
        case Notify::SettingsFiles::UseAndDeleteCorrupt:
        {
            // a superseded copy (it may hold an old secret, password or header value)
            FlashWriteGuard guard;
            LittleFS.remove(CORRUPT_PATH);
            log_->info("Notify: the superseded /notify.bin.corrupt was deleted");
            break;
        }
        case Notify::SettingsFiles::SetAsideDamaged:
        {
            c = Notify::Config();
            log_->error("Notify: /notify.bin damaged - webhook and e-mail off (kept as /notify.bin.corrupt)");
            FlashWriteGuard guard;
            LittleFS.remove(CORRUPT_PATH);
            LittleFS.rename(FILE_PATH, CORRUPT_PATH);
            break;
        }
        case Notify::SettingsFiles::TakeBack:
        {
            // 0.6.0 reads this version's file (version 2) as damaged and keeps
            // it as /notify.bin.corrupt: after an upgrade back it is taken back
            FlashWriteGuard guard;
            if (LittleFS.rename(CORRUPT_PATH, FILE_PATH) && readSettings(FILE_PATH, c, memory))
            {
                log_->warning("Notify: settings taken back from /notify.bin.corrupt (written by a newer version, "
                              "set aside by a downgrade)");
            }
            else
            {
                c = Notify::Config();
            }
            break;
        }
        case Notify::SettingsFiles::Use:
        case Notify::SettingsFiles::Defaults:
            break;
        }
    }
    applyWanted(c);
    lastHeartbeatUp_ = upS();
    if (xTaskCreatePinnedToCore(taskMain, "notify", TASK_STACK, nullptr, TASK_PRIORITY, &task_, TASK_CORE) != pdPASS)
    {
        task_ = nullptr;
        logger.error("Notify task not created (memory)");
    }
    log_->logf(LogLevel::INFO, "Notify: webhook %s, e-mail %s", c.whEnabled ? "on" : "off",
               c.smtpEnabled ? "on" : "off");
}

void settings(Notify::Config &out)
{
    std::lock_guard<std::mutex> l(cfgMtx_);
    out = pending_ ? *pending_ : my_;
}

Notify::Config settings()
{
    std::lock_guard<std::mutex> l(cfgMtx_);
    return pending_ ? *pending_ : my_;
}

const char *save(const Notify::Config &c, bool *appliedNow)
{
    if (appliedNow)
    {
        *appliedNow = false;
    }
    if (const char *e = Notify::checkConfig(c))
    {
        return e;
    }
    if (!FileSystem::mounted())
    {
        return "the storage is not mounted";
    }
    {
        FlashWriteGuard guard;
        if (!writeFile(c))
        {
            log_->error("Notify: writing /notify.bin failed - nothing changed");
            return "saving failed (storage) - nothing changed";
        }
    }
    // Saved. The store learns at once what the channels want (it queues the
    // events for them); the task takes the settings over at its next pass.
    // Without memory for the task's copy the save still counts:
    // the file holds it and the next start applies it
    applyWanted(c);
    Notify::Config *next = new (std::nothrow) Notify::Config(c);
    if (!next)
    {
        log_->warning("Notify: settings saved; no memory to hand them to the task - they apply after a restart");
        return nullptr;
    }
    {
        std::lock_guard<std::mutex> l(cfgMtx_);
        if (pending_)
        {
            memset(pending_, 0, sizeof(*pending_));
            delete pending_;
        }
        pending_ = next; // the task takes it over at its next pass
    }
    if (appliedNow)
    {
        *appliedNow = true;
    }
    if (task_)
    {
        xTaskNotifyGive(task_);
    }
    log_->logf(LogLevel::INFO, "Notify: settings saved (webhook %s, e-mail %s)", c.whEnabled ? "on" : "off",
               c.smtpEnabled ? "on" : "off");
    return nullptr;
}

bool newSecret(char *out, size_t cap)
{
    uint8_t r[20];
    if (cap < 47 || !SecureRandom::fill(r, sizeof(r)))
    {
        return false;
    }
    static const char H[] = "0123456789abcdef";
    memcpy(out, "whsec_", 6);
    for (size_t i = 0; i < sizeof(r); i++)
    {
        out[6 + 2 * i] = H[r[i] >> 4];
        out[6 + 2 * i + 1] = H[r[i] & 15];
    }
    out[46] = '\0';
    memset(r, 0, sizeof(r));
    return true;
}

// The secrets of a settings copy (the password, the webhook secret, the header values)
static void wipeSecrets(Notify::Config &c)
{
    memset(c.pass, 0, sizeof(c.pass));
    memset(c.secret, 0, sizeof(c.secret));
    for (auto &h : c.headers)
    {
        memset(h.value, 0, sizeof(h.value));
    }
}

const char *saveCa(uint8_t channel, const char *pem, size_t len)
{
    if (channel >= Notify::CHANNELS)
    {
        return "unknown channel";
    }
    if (const char *e = Notify::checkPem(pem, len))
    {
        return e;
    }
    static char why[96];
    if (!TlsClient::parseCa(pem, len, why, sizeof(why)))
    {
        return why;
    }
    if (!FileSystem::mounted())
    {
        return "the storage is not mounted";
    }
    // On the heap (~1.8 kB; this runs in the loop task, design 2)
    std::unique_ptr<Notify::Config> cp(new (std::nothrow) Notify::Config);
    if (!cp)
    {
        return "low memory - try again";
    }
    Notify::Config &c = *cp;
    settings(c);
    Notify::TlsSettings &t = channel == Notify::CH_WEBHOOK ? c.whTls : c.smtpTls;
    {
        FlashWriteGuard guard;
        File f = LittleFS.open(CA_TMP, "w");
        const size_t w = f ? f.write((const uint8_t *)pem, len) : 0;
        if (f)
        {
            f.close();
        }
        File chk = LittleFS.open(CA_TMP, "r");
        const size_t onFlash = chk ? chk.size() : 0;
        if (chk)
        {
            chk.close();
        }
        if (w != len || onFlash != len)
        {
            LittleFS.remove(CA_TMP);
            wipeSecrets(c);
            return "saving failed (storage) - nothing changed";
        }
        // rename replaces the old file in one step (no moment without a CA)
        if (!LittleFS.rename(CA_TMP, caPath(channel)))
        {
            wipeSecrets(c);
            return "saving failed (storage)";
        }
    }
    t.caLen = (uint16_t)len;
    const char *e = save(c);
    wipeSecrets(c);
    // the file is already the new CA (a channel in CA mode uses it): say so
    return e ? "the CA file was stored, but the settings were not saved - upload it again" : nullptr;
}

const char *clearCa(uint8_t channel)
{
    if (channel >= Notify::CHANNELS)
    {
        return "unknown channel";
    }
    std::unique_ptr<Notify::Config> cp(new (std::nothrow) Notify::Config);
    if (!cp)
    {
        return "low memory - try again";
    }
    Notify::Config &c = *cp;
    settings(c);
    Notify::TlsSettings &t = channel == Notify::CH_WEBHOOK ? c.whTls : c.smtpTls;
    if (t.verify == (uint8_t)Notify::TlsVerify::Ca)
    {
        wipeSecrets(c);
        return "the CA mode uses this certificate: choose another verification first";
    }
    t.caLen = 0;
    const char *e = save(c);
    wipeSecrets(c);
    if (!e && FileSystem::mounted())
    {
        FlashWriteGuard guard;
        LittleFS.remove(caPath(channel));
    }
    return e;
}

bool requestTest(uint8_t channel)
{
    if (channel >= Notify::CHANNELS || !task_)
    {
        return false;
    }
    testWanted_[channel] = true;
    xTaskNotifyGive(task_);
    return true;
}

View view()
{
    std::lock_guard<std::mutex> l(viewMtx_);
    return view_;
}

uint32_t stackFree()
{
    return task_ ? uxTaskGetStackHighWaterMark(task_) : 0;
}

bool tlsFits()
{
    return HeapGuard::tlsFits(HeapGuard::tlsHeap());
}
} // namespace NotifyTask

#if defined(SMSGW_BENCH_TESTS)
namespace NotifyTask
{
const char *benchTlsUrl(const char *url)
{
    if (bench::running)
    {
        return "busy: a run is in progress";
    }
    if (url && url[0])
    {
        Notify::HttpUrl u;
        if (const char *e = Notify::parseUrl(url, u))
        {
            return e;
        }
    }
    std::lock_guard<std::mutex> l(bench::mtx);
    snprintf(bench::url, sizeof(bench::url), "%s", url ? url : "");
    return nullptr;
}

bool benchTlsRun(uint32_t count, uint32_t gapMs, bool handshakeOnly, bool noGate)
{
    if (bench::running || !task_)
    {
        return false;
    }
    bench::noGate = noGate;
    bench::count = count;
    bench::gapMs = gapMs;
    bench::hsOnly = handshakeOnly;
    bench::stop = false;
    bench::running = true;
    bench::wanted = true;
    xTaskNotifyGive(task_);
    return true;
}

void benchTlsStop()
{
    bench::stop = true;
}

namespace
{
void phasesJson(Print &o, const TlsClient::Stats &s)
{
    o.print("{");
    for (uint8_t p = 0; p < TlsClient::P_COUNT; p++)
    {
        o.printf("%s\"%s\":[%lu,%lu,%lu]", p ? "," : "", TlsClient::phaseName(p), (unsigned long)s.ph[p].free,
                 (unsigned long)s.ph[p].largest, (unsigned long)s.ph[p].min);
    }
    o.printf(",\"connectMs\":%lu,\"handshakeMs\":%lu,\"totalMs\":%lu,\"tlsPeak\":%lu,\"tlsLeft\":%lu,"
             "\"verifyFlags\":%lu,\"dates\":%s,\"cipher\":\"%s\"}",
             (unsigned long)s.connectMs, (unsigned long)s.handshakeMs, (unsigned long)s.totalMs,
             (unsigned long)s.tlsPeak, (unsigned long)s.tlsLeft, (unsigned long)s.verifyFlags,
             s.datesChecked ? "true" : "false", s.cipher ? s.cipher : "");
}
} // namespace

void benchTlsJson(Print &o)
{
    using namespace bench;
    const Agg &a = agg;
    o.printf("{\"running\":%s,\"url\":\"%s\",\"mode\":\"%s\",\"runs\":%lu,\"done\":%lu,\"ok\":%lu,"
             "\"failed\":%lu,\"held\":%lu,\"lastStatus\":%d,\"lastError\":\"%s\",\"cipher\":\"%s\",\"dates\":%s,",
             running ? "true" : "false", url, a.mode, (unsigned long)a.runs,
             (unsigned long)a.done, (unsigned long)a.ok, (unsigned long)a.failed, (unsigned long)a.held,
             a.lastStatus, a.lastErr, a.cipher, a.datesChecked ? "true" : "false");
    o.printf("\"minFree\":%lu,\"minLargestHandshake\":%lu,\"maxUse\":%lu,\"maxTlsPeak\":%lu,\"maxTlsLeft\":%lu,"
             "\"hsMin\":%lu,\"hsMax\":%lu,\"hsAvg\":%lu,\"totalMax\":%lu,",
             (unsigned long)(a.minFree == UINT32_MAX ? 0 : a.minFree),
             (unsigned long)(a.minLargestHs == UINT32_MAX ? 0 : a.minLargestHs), (unsigned long)a.maxUse,
             (unsigned long)a.maxTlsPeak, (unsigned long)a.maxTlsLeft,
             (unsigned long)(a.hsMin == UINT32_MAX ? 0 : a.hsMin), (unsigned long)a.hsMax,
             (unsigned long)(a.hsN ? a.hsSum / a.hsN : 0), (unsigned long)a.totalMax);
    o.printf("\"before\":[%lu,%lu],\"after\":[%lu,%lu],\"stack\":[%lu,%lu],\"stackNow\":%lu,\"phaseMin\":{",
             (unsigned long)a.beforeFree, (unsigned long)a.beforeLargest, (unsigned long)a.afterFree,
             (unsigned long)a.afterLargest, (unsigned long)a.stackBefore, (unsigned long)a.stackAfter,
             (unsigned long)stackFree());
    for (uint8_t p = 0; p < TlsClient::P_COUNT; p++)
    {
        o.printf("%s\"%s\":[%lu,%lu]", p ? "," : "", TlsClient::phaseName(p),
                 (unsigned long)(a.phMinFree[p] == UINT32_MAX ? 0 : a.phMinFree[p]),
                 (unsigned long)(a.phMinLargest[p] == UINT32_MAX ? 0 : a.phMinLargest[p]));
    }
    o.print("},\"first\":");
    phasesJson(o, a.first);
    o.print(",\"last\":");
    phasesJson(o, a.last);
    o.print(",\"real\":");
    phasesJson(o, real);
    o.printf(",\"tlsHeldNow\":%lu}", (unsigned long)TlsClient::tlsHeld());
}
} // namespace NotifyTask
#endif
