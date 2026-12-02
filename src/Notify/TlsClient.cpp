/**
 * SMS Gateway Pro
 *
 * TlsClient - see TlsClient.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "TlsClient.h"
#include "Config.h"

#include <Arduino.h>
#include <atomic>
#include <cstdint>
#include <esp_crt_bundle.h>
#include <esp_heap_caps.h>
#include <lwip/sockets.h>
#include <mbedtls/asn1.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/platform.h>
#include <mbedtls/sha256.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <new>
#include <time.h>

#include "../Hardware/HeapGuard.h"
#include "../Security/SecureRandom.h"

// The bundle's own verify callback (esp_crt_bundle.c, a global symbol):
// it clears NOT_TRUSTED when the chain's top certificate is signed by a
// CA of the bundle. The session's callback calls it first, then adds the
// date checks
extern "C" int esp_crt_verify_callback(void *buf, mbedtls_x509_crt *crt, int depth, uint32_t *flags);

namespace TlsClient
{
namespace
{
constexpr uint32_t WAIT_SLICE_MS = 250;
constexpr uint32_t HEAP_CAPS = MALLOC_CAP_8BIT;

// --- the guarded allocator (every build) and the counter (bench builds) ---------------------
std::atomic<int32_t> held_{0};
std::atomic<int32_t> peak_{0};
std::atomic<uint32_t> refused_{0};

void *guardedCalloc(size_t n, size_t size)
{
    if (size && n > SIZE_MAX / size)
    {
        return nullptr;
    }
    const size_t want = n * size;
    // refused before the heap is taken below the caller's floor: the session
    // floor for the task running the TLS session, MBEDTLS_FLOOR for every
    // other caller (HeapGuard.h)
    void *const owner = HeapGuard::tlsSessionTask().load(std::memory_order_relaxed);
    const size_t floor = HeapGuard::floorFor(owner == (void *)xTaskGetCurrentTaskHandle(), owner != nullptr,
                                             HeapGuard::mbedtlsSessionFloor().load(std::memory_order_relaxed),
                                             HeapGuard::mbedtlsOtherFloor().load(std::memory_order_relaxed));
    if (!HeapGuard::mbedtlsAllocOk(heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT), want, floor))
    {
        refused_.fetch_add(1, std::memory_order_relaxed);
        return nullptr;
    }
    // what esp_mbedtls_mem_calloc does with CONFIG_MBEDTLS_INTERNAL_MEM_ALLOC;
    // NULL here (no block large enough) counts as a refusal too
    void *p = heap_caps_calloc(n, size, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!p && want)
    {
        refused_.fetch_add(1, std::memory_order_relaxed);
    }
#if defined(SMSGW_BENCH_TESTS)
    if (p)
    {
        const int32_t a = (int32_t)heap_caps_get_allocated_size(p);
        const int32_t h = held_.fetch_add(a) + a;
        int32_t pk = peak_.load();
        while (h > pk && !peak_.compare_exchange_weak(pk, h))
        {
        }
    }
#endif
    return p;
}

void guardedFree(void *p)
{
    if (p)
    {
#if defined(SMSGW_BENCH_TESTS)
        held_.fetch_sub((int32_t)heap_caps_get_allocated_size(p));
#endif
        heap_caps_free(p);
    }
}

int rng(void *, unsigned char *out, size_t n)
{
    return SecureRandom::fill(out, n) ? 0 : MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

bool waitFd(int fd, bool forWrite, uint32_t ms)
{
    fd_set s;
    FD_ZERO(&s);
    FD_SET(fd, &s);
    struct timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    const int r = forWrite ? lwip_select(fd + 1, nullptr, &s, nullptr, &tv) : lwip_select(fd + 1, &s, nullptr, nullptr, &tv);
    return r > 0;
}

int bioSend(void *ctx, const unsigned char *b, size_t n)
{
    const int fd = *(const int *)ctx;
    const int r = lwip_send(fd, b, n, 0);
    if (r >= 0)
    {
        return r;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK)
    {
        waitFd(fd, true, WAIT_SLICE_MS);
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    return errno == ECONNRESET || errno == EPIPE ? MBEDTLS_ERR_NET_CONN_RESET : MBEDTLS_ERR_NET_SEND_FAILED;
}

int bioRecv(void *ctx, unsigned char *b, size_t n)
{
    const int fd = *(const int *)ctx;
    if (!waitFd(fd, false, WAIT_SLICE_MS))
    {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    const int r = lwip_recv(fd, b, n, 0);
    if (r >= 0)
    {
        return r; // 0 = the peer closed
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK)
    {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    return errno == ECONNRESET ? MBEDTLS_ERR_NET_CONN_RESET : MBEDTLS_ERR_NET_RECV_FAILED;
}

int64_t clockNow()
{
    const time_t t = time(nullptr);
    return t > 1700000000 ? (int64_t)t : 0;
}

Notify::CertTime certTime(const mbedtls_x509_time &t)
{
    return {t.year, t.mon, t.day, t.hour, t.min, t.sec};
}

void flagsText(uint32_t f, char *out, size_t cap)
{
    if (f & MBEDTLS_X509_BADCERT_EXPIRED)
    {
        snprintf(out, cap, "certificate expired");
    }
    else if (f & MBEDTLS_X509_BADCERT_FUTURE)
    {
        snprintf(out, cap, "certificate not valid yet");
    }
    else if (f & MBEDTLS_X509_BADCERT_CN_MISMATCH)
    {
        snprintf(out, cap, "certificate is for another host name");
    }
    else if (f & MBEDTLS_X509_BADCERT_NOT_TRUSTED)
    {
        snprintf(out, cap, "certificate not trusted (unknown CA)");
    }
    else if (f & (MBEDTLS_X509_BADCERT_BAD_MD | MBEDTLS_X509_BADCERT_BAD_PK | MBEDTLS_X509_BADCERT_BAD_KEY))
    {
        snprintf(out, cap, "certificate uses a refused algorithm / key");
    }
    else
    {
        snprintf(out, cap, "certificate refused (flags 0x%lx)", (unsigned long)f);
    }
}
} // namespace

const char *phaseName(uint8_t p)
{
    static const char *const n[P_COUNT] = {"before",   "created",       "handshake", "handshaken",
                                           "request", "response", "freed"};
    return p < P_COUNT ? n[p] : "?";
}

// --- Meter (bench builds) ---------------------------------------------------------------------

#if defined(SMSGW_BENCH_TESTS)
void Meter::start()
{
    for (auto &p : s_->ph)
    {
        p = Phase();
    }
    s_->ph[P_HANDSHAKE].largest = UINT32_MAX;
    s_->ph[P_REQUEST].largest = UINT32_MAX;
    const uint32_t f = heap_caps_get_free_size(HEAP_CAPS);
    s_->ph[P_BEFORE] = {f, (uint32_t)heap_caps_get_largest_free_block(HEAP_CAPS), f};
    on_ = heap_caps_monitor_local_minimum_free_size_start() == ESP_OK;
}

void Meter::sample(uint8_t p)
{
    const uint32_t l = heap_caps_get_largest_free_block(HEAP_CAPS);
    if (l < s_->ph[p].largest)
    {
        s_->ph[p].largest = l;
    }
}

void Meter::mark(uint8_t p)
{
    Phase &x = s_->ph[p];
    x.free = heap_caps_get_free_size(HEAP_CAPS);
    const uint32_t l = heap_caps_get_largest_free_block(HEAP_CAPS);
    x.largest = x.largest && x.largest < l ? x.largest : l;
    x.min = on_ ? (uint32_t)heap_caps_get_minimum_free_size(HEAP_CAPS) : x.free;
    if (x.min > x.free)
    {
        x.min = x.free;
    }
    if (on_)
    {
        // the next phase's minimum starts now
        heap_caps_monitor_local_minimum_free_size_stop();
        on_ = heap_caps_monitor_local_minimum_free_size_start() == ESP_OK;
    }
}

void Meter::stop()
{
    if (on_)
    {
        heap_caps_monitor_local_minimum_free_size_stop();
        on_ = false;
    }
}
#endif

// --- Session -----------------------------------------------------------------------------------

struct Session::Impl
{
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    int fd = -1;
    bool bundle = false, handshaken = false;
    Notify::TlsMode mode = Notify::TlsMode::Bundle;
    uint8_t pin[Notify::FINGERPRINT_BYTES];
    bool pinOk = false;
    int64_t now = 0;
    bool datesChecked = false;
    uint32_t flags = 0;
    bool ipHost = false; // an IPv4 URL: no SNI, the iPAddress SAN checked here
    uint8_t ip[4] = {};
};

namespace
{
int verifyCb(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    Session::Impl *x = (Session::Impl *)ctx;
    if (x->mode == Notify::TlsMode::Pin)
    {
        // Only the server's own certificate counts; the chain is not checked
        if (depth == 0)
        {
            uint8_t h[32];
            x->pinOk = mbedtls_sha256(crt->raw.p, crt->raw.len, h, 0) == 0 && Notify::fingerprintEqual(h, x->pin);
        }
        *flags = 0;
        return 0;
    }
    int r = 0;
    if (x->bundle)
    {
        r = esp_crt_verify_callback(nullptr, crt, depth, flags);
    }
    const Notify::DateCheck dc =
        Notify::certDateCheck(x->mode, x->now, certTime(crt->valid_from), certTime(crt->valid_to));
    if (dc.checked)
    {
        if (dc.flags & Notify::DATE_EXPIRED)
        {
            *flags |= MBEDTLS_X509_BADCERT_EXPIRED;
        }
        if (dc.flags & Notify::DATE_FUTURE)
        {
            *flags |= MBEDTLS_X509_BADCERT_FUTURE;
        }
        x->datesChecked = true;
    }
    if (depth == 0 && x->ipHost)
    {
        // the name check mbedTLS would do with the host name, for the address
        bool match = false;
        for (const mbedtls_x509_sequence *san = &crt->subject_alt_names; san && san->buf.p; san = san->next)
        {
            if ((san->buf.tag & MBEDTLS_ASN1_TAG_VALUE_MASK) == MBEDTLS_X509_SAN_IP_ADDRESS &&
                Notify::sanIpMatches(san->buf.p, san->buf.len, x->ip))
            {
                match = true;
            }
        }
        if (!match)
        {
            *flags |= MBEDTLS_X509_BADCERT_CN_MISMATCH;
        }
    }
    x->flags |= *flags;
    return r;
}
} // namespace

Session::Session() : x_(nullptr) {}

Session::~Session()
{
    end();
}

bool Session::begin(int fd, const Params &p, Meter *m, char *err, size_t cap)
{
    end();
    x_ = new (std::nothrow) Impl();
    if (!x_)
    {
        snprintf(err, cap, "TLS: no memory");
        return false;
    }
    Impl &x = *x_;
    // the contexts initialised before any return (end() frees them)
    mbedtls_ssl_init(&x.ssl);
    mbedtls_ssl_config_init(&x.conf);
    mbedtls_x509_crt_init(&x.ca);
    x.fd = fd;
    x.mode = p.mode;
    x.now = clockNow();
    x.ipHost = Notify::parseIpv4(p.host, x.ip);
    if (Notify::needsClock(p.mode) && !x.now)
    {
        snprintf(err, cap, "TLS: no valid clock for the certificate dates");
        return false;
    }
    const int fl = lwip_fcntl(fd, F_GETFL, 0);
    lwip_fcntl(fd, F_SETFL, fl | O_NONBLOCK);

    int ret = mbedtls_ssl_config_defaults(&x.conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                          MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret)
    {
        describe(ret, err, cap);
        return false;
    }
    mbedtls_ssl_conf_rng(&x.conf, rng, nullptr);
    switch (p.mode)
    {
    case Notify::TlsMode::Bundle:
        if (esp_crt_bundle_attach(&x.conf) != ESP_OK)
        {
            snprintf(err, cap, "TLS: certificate bundle not available");
            return false;
        }
        x.bundle = true;
        mbedtls_ssl_conf_authmode(&x.conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        break;
    case Notify::TlsMode::CaPem:
        ret = p.caPem ? mbedtls_x509_crt_parse(&x.ca, (const unsigned char *)p.caPem, strlen(p.caPem) + 1) : -1;
        if (ret != 0)
        {
            snprintf(err, cap, ret < 0 ? "TLS: the CA certificate does not parse" : "TLS: part of the CA does not parse");
            return false;
        }
        mbedtls_ssl_conf_ca_chain(&x.conf, &x.ca, nullptr);
        mbedtls_ssl_conf_authmode(&x.conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        break;
    case Notify::TlsMode::Pin:
        if (!p.pin)
        {
            snprintf(err, cap, "TLS: no fingerprint");
            return false;
        }
        memcpy(x.pin, p.pin, sizeof(x.pin));
        // The verify callback decides (the chain may be one self-signed certificate)
        mbedtls_ssl_conf_authmode(&x.conf, MBEDTLS_SSL_VERIFY_OPTIONAL);
        break;
    case Notify::TlsMode::Insecure:
        mbedtls_ssl_conf_authmode(&x.conf, MBEDTLS_SSL_VERIFY_NONE);
        break;
    default:
        snprintf(err, cap, "TLS: no mode");
        return false;
    }
    mbedtls_ssl_conf_verify(&x.conf, verifyCb, &x);
    ret = mbedtls_ssl_setup(&x.ssl, &x.conf);
    if (ret == 0)
    {
        // SNI and the name checked when verified; an IP address is no host
        // name (RFC 6066: no SNI), the verify callback checks it against the
        // certificate's iPAddress names instead
        ret = mbedtls_ssl_set_hostname(&x.ssl, x.ipHost ? nullptr : p.host);
    }
    if (ret)
    {
        describe(ret, err, cap);
        return false;
    }
    mbedtls_ssl_set_bio(&x.ssl, &x.fd, bioSend, bioRecv, nullptr);
    if (m)
    {
        m->mark(P_CREATED);
    }

    const uint32_t t0 = millis();
    while (!mbedtls_ssl_is_handshake_over(&x.ssl))
    {
        ret = mbedtls_ssl_handshake_step(&x.ssl);
        if (m)
        {
            m->sample(P_HANDSHAKE);
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE)
        {
            if (millis() - t0 > p.handshakeMs)
            {
                snprintf(err, cap, "TLS handshake timeout (%u s)", (unsigned)(p.handshakeMs / 1000));
                return false;
            }
            continue;
        }
        if (ret)
        {
            if (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED)
            {
                flagsText(mbedtls_ssl_get_verify_result(&x.ssl), err, cap);
            }
            else
            {
                describe(ret, err, cap);
            }
            return false;
        }
    }
    if (m)
    {
        m->mark(P_HANDSHAKE);
        m->stats()->handshakeMs = millis() - t0;
        m->stats()->cipher = mbedtls_ssl_get_ciphersuite(&x.ssl);
        m->stats()->verifyFlags = x.flags;
        m->stats()->datesChecked = x.datesChecked;
    }
    x.handshaken = true;
    if (p.mode == Notify::TlsMode::Pin && !x.pinOk)
    {
        snprintf(err, cap, "certificate fingerprint does not match the pin");
        return false;
    }
    if (m)
    {
        m->mark(P_HANDSHAKEN);
    }
    return true;
}

bool Session::writeAll(const char *d, size_t n, uint32_t deadlineMs)
{
    if (!x_ || !x_->handshaken)
    {
        return false;
    }
    while (n)
    {
        const int r = mbedtls_ssl_write(&x_->ssl, (const unsigned char *)d, n);
        if (r > 0)
        {
            d += r;
            n -= (size_t)r;
            continue;
        }
        if ((r != MBEDTLS_ERR_SSL_WANT_WRITE && r != MBEDTLS_ERR_SSL_WANT_READ) ||
            (int32_t)(millis() - deadlineMs) >= 0)
        {
            return false;
        }
    }
    return true;
}

int Session::read(char *d, size_t cap, uint32_t)
{
    if (!x_ || !x_->handshaken)
    {
        return -1;
    }
    const int r = mbedtls_ssl_read(&x_->ssl, (unsigned char *)d, cap);
    if (r > 0)
    {
        return r;
    }
    if (r == 0 || r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
    {
        return 0;
    }
    if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE)
    {
        return -2;
    }
    return -1;
}

void Session::end()
{
    if (!x_)
    {
        return;
    }
    if (x_->handshaken)
    {
        mbedtls_ssl_close_notify(&x_->ssl); // best effort, one try
    }
    mbedtls_ssl_free(&x_->ssl);
    if (x_->bundle)
    {
        esp_crt_bundle_detach(&x_->conf);
    }
    mbedtls_ssl_config_free(&x_->conf);
    mbedtls_x509_crt_free(&x_->ca);
    memset(x_->pin, 0, sizeof(x_->pin));
    delete x_;
    x_ = nullptr;
}

bool Session::datesChecked() const
{
    return x_ && x_->datesChecked;
}

uint32_t Session::verifyFlags() const
{
    return x_ ? x_->flags : 0;
}

bool parseCa(const char *pem, size_t len, char *err, size_t cap)
{
    // mbedtls_x509_crt_parse wants the PEM NUL-terminated (and its length with the NUL)
    char *b = (char *)malloc(len + 1);
    if (!b)
    {
        snprintf(err, cap, "no memory to check the certificate");
        return false;
    }
    memcpy(b, pem, len);
    b[len] = '\0';
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    const int r = mbedtls_x509_crt_parse(&crt, (const unsigned char *)b, len + 1);
    bool ok = r == 0;
    if (r < 0)
    {
        char t[48];
        mbedtls_strerror(r, t, sizeof(t));
        snprintf(err, cap, "the certificate does not parse (%s)", t);
    }
    else if (r > 0)
    {
        snprintf(err, cap, "%d of the certificates do not parse", r);
    }
    else
    {
        // Each certificate must be valid now when the clock is (a dated
        // CA is the most common mistake); without a clock it is not checked
        const int64_t now = clockNow();
        for (const mbedtls_x509_crt *c = &crt; c && c->raw.len; c = c->next)
        {
            const uint32_t d = Notify::certDateFlags(certTime(c->valid_from), certTime(c->valid_to), now);
            if (now && d)
            {
                snprintf(err, cap, d & Notify::DATE_EXPIRED ? "the certificate has expired"
                                                            : "the certificate is not valid yet");
                ok = false;
                break;
            }
        }
    }
    mbedtls_x509_crt_free(&crt);
    free(b);
    return ok;
}

void installAllocator()
{
    mbedtls_platform_set_calloc_free(guardedCalloc, guardedFree);
}

uint32_t allocRefused()
{
    return refused_.load(std::memory_order_relaxed);
}

uint32_t tlsHeld()
{
    const int32_t h = held_.load();
    return h > 0 ? (uint32_t)h : 0;
}

uint32_t tlsPeak()
{
    return (uint32_t)peak_.load();
}

void resetPeak()
{
    peak_.store(held_.load());
}

void describe(int ret, char *out, size_t cap)
{
    // mbedTLS combines a high-level and a low-level code (e.g. an X.509
    // parse error + ASN.1 out of memory): either part an allocation failure
    // (the guarded allocator's refusal) = out of memory
    const int high = -((-ret) & 0xFF80), low = -((-ret) & 0x7F);
    if (ret < 0 && (low == MBEDTLS_ERR_ASN1_ALLOC_FAILED || low == MBEDTLS_ERR_MPI_ALLOC_FAILED ||
                    high == MBEDTLS_ERR_SSL_ALLOC_FAILED || high == MBEDTLS_ERR_X509_ALLOC_FAILED ||
                    high == MBEDTLS_ERR_PK_ALLOC_FAILED || high == MBEDTLS_ERR_ECP_ALLOC_FAILED))
    {
        snprintf(out, cap, "TLS: out of memory (-0x%04x)", (unsigned)-ret);
        return;
    }
    switch (ret)
    {
    case MBEDTLS_ERR_SSL_ALLOC_FAILED:
    case MBEDTLS_ERR_X509_ALLOC_FAILED:
    case MBEDTLS_ERR_MPI_ALLOC_FAILED:
    case MBEDTLS_ERR_ECP_ALLOC_FAILED:
    case MBEDTLS_ERR_PK_ALLOC_FAILED:
        snprintf(out, cap, "TLS: out of memory (-0x%04x)", (unsigned)-ret);
        return;
    case MBEDTLS_ERR_SSL_CONN_EOF:
    case MBEDTLS_ERR_NET_CONN_RESET:
        snprintf(out, cap, "TLS: the server closed the connection during the handshake");
        return;
    case MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE:
        snprintf(out, cap, "TLS: the server sent a fatal alert");
        return;
    case MBEDTLS_ERR_X509_FATAL_ERROR:
        // the bundle's callback: no CA of the bundle signed the chain
        snprintf(out, cap, "certificate not trusted (no CA of the bundle)");
        return;
    case MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE:
        snprintf(out, cap, "TLS: handshake failure (no common cipher / version?)");
        return;
    default:
        break;
    }
    char t[64];
    mbedtls_strerror(ret, t, sizeof(t));
    snprintf(out, cap, "TLS -0x%04x %s", (unsigned)-ret, t);
}
} // namespace TlsClient
