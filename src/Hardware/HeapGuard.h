/**
 * SMS Gateway Pro
 *
 * Usable heap and the memory guards built on it (pure part, unit-tested
 * natively in test/test_heap_guard). Taken over from the expLORA gateway
 * firmware with its measurements (Pro = this board).
 *
 * ESP.getFreeHeap() / ESP.getMaxAllocHeap() count MALLOC_CAP_INTERNAL. On the
 * classic ESP32 (Pro) that includes ~33 kB of IRAM that only allows 32-bit
 * access (one 32,756 B block): malloc, String, lwIP and mbedTLS never get it.
 * Measured on the Pro (25add44): idle internal 76,944 / block 36,852, but the
 * 8-bit heap 43,752 / 36,852; during 5 parallel /sensors the internal figures
 * were 38,876 / 32,756 while the 8-bit heap was down to 5,684 / 4,340 and
 * allocations failed (connection resets, once an abort in the Ethernet RX
 * task). On the ESP32-S3 (Lite) both are the same, ~109 kB at idle. Every
 * decision here uses the 8-bit heap.
 *
 * On a board with PSRAM in the heap MALLOC_CAP_8BIT also counts the PSRAM.
 * mbedTLS allocates internal RAM only (CONFIG_MBEDTLS_INTERNAL_MEM_ALLOC),
 * so the TLS checks use tlsHeap() = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;
 * on the Pro and the Lite (no PSRAM) both views are the same.
 *
 * Copyright Pajenicko s.r.o., Igor Sverma (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#ifdef ESP_PLATFORM
#include <esp_heap_caps.h>
#include <sdkconfig.h>
#endif

namespace HeapGuard
{
// Free bytes and largest free block of the heap malloc can use
struct Heap
{
    size_t free;
    size_t largest;
};

#ifdef ESP_PLATFORM
inline Heap usable()
{
    return {heap_caps_get_free_size(MALLOC_CAP_8BIT), heap_caps_get_largest_free_block(MALLOC_CAP_8BIT)};
}

// The internal 8-bit heap, where mbedTLS allocates (without PSRAM = usable())
inline Heap tlsHeap()
{
    return {heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
            heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)};
}
#endif

// Left free after a guarded peak for everything else: Ethernet / WiFi RX
// frames, lwIP (new connections, their 503 answers), newlib locks, the loop
// task (logs, settings saves). The Pro failed at
// 5.7 kB free / 4.3 kB largest block
constexpr size_t BASE_RESERVE = 8000;

// While the setup / recovery access point runs (its WiFi driver holds
// ~30 kB, design 7) the REST API's admissions (a request body, a read
// page's copy) keep this much more free on top of BASE_RESERVE: the API
// stress inside the access point's window went down to 6.4 kB free with
// BASE_RESERVE alone (measured on the board). The admin pages keep their own admission (the
// admin may need them right then: the access point is for repairs)
constexpr size_t AP_RESERVE = 10000;

// The extra reserve now (0, or AP_RESERVE while the access point runs:
// Network/Uplink.cpp sets it), any task
inline std::atomic<uint32_t> &extraReserve()
{
    static std::atomic<uint32_t> r{0};
    return r;
}

// Per heavy response already running: what it may still allocate after it
// was admitted. Handlers run one after another in the AsyncTCP task and a
// response starts sending before its handler's task event ends, so the
// next admission sees what the running ones hold; they can still grow by
// their lwIP in-flight copy (up to TCP_SND_BUF, 5,744 B) and, for a streamed
// page, by a next piece larger than the current one (~2 kB)
constexpr size_t ACTIVE_GROWTH = 8000;

// Responses that are still going out and may still grow by ACTIVE_GROWTH
// (each admission looked only at the free heap of the moment,
// not at what the others were promised): the web server's heavy pages and
// the API's read pages. Every admission (admin pages, API bodies, the
// StoreTask's read-page copies) counts all of them; any task
inline std::atomic<uint32_t> &streaming()
{
    static std::atomic<uint32_t> n{0};
    return n;
}
// At most this many responses can be going out (3 heavy web pages, 4 API
// read pages, margin): a count above it is clamped (a stray decrement
// would otherwise wrap and block every admission until a restart)
constexpr uint32_t STREAMING_MAX = 16;
inline std::atomic<uint32_t> &streamingUnderflows()
{
    static std::atomic<uint32_t> n{0};
    return n;
}
// One response stopped going out; never below 0 (counted when it would be)
inline void streamingEnd()
{
    uint32_t v = streaming().load();
    while (v > 0 && !streaming().compare_exchange_weak(v, v - 1))
    {
    }
    if (v == 0)
    {
        streamingUnderflows()++;
    }
}
// The growth still to expect from the responses going out now
inline size_t streamingGrowth(uint32_t exceptOwn = 0)
{
    uint32_t n = streaming().load();
    n = n > STREAMING_MAX ? STREAMING_MAX : n;
    return (n > exceptOwn ? n - exceptOwn : 0) * ACTIVE_GROWTH;
}


// Page built as one String and sent with send(): the String and the
// response's copy of it, then while it goes out the remaining content, its
// substring and the piece being written (<= TCP_SND_BUF), plus the lwIP
// in-flight copy (together <= TCP_SND_BUF) and the connection itself
// (request, headers, ~1.5 kB): 2 x size + 8 kB
constexpr size_t STRING_PAGE_OVERHEAD = 8000;
inline size_t stringPagePeak(size_t pageSize)
{
    return 2 * pageSize + STRING_PAGE_OVERHEAD;
}

// Page streamed piece by piece (chunked): the piece (<= ~4 kB), the
// response's send buffer (<= TCP_SND_BUF + chunk header, the largest single
// allocation), the lwIP in-flight copy (<= TCP_SND_BUF) and the connection.
// Measured: ~6-11 kB per page in flight (Pro / Lite, 5 parallel)
constexpr size_t STREAMED_PAGE_PEAK = 16000;
constexpr size_t STREAMED_PAGE_BLOCK = 6144;

// mbedTLS's allocations are guarded (TlsClient::installAllocator, every
// build): one that would leave the 8-bit heap below the caller's floor is
// refused (NULL) - mbedTLS then fails cleanly ("TLS: out of memory")
// instead of taking the last of the heap; one larger than any free block
// fails in heap_caps_calloc itself, the same way (asking for the
// largest block per allocation walks the heap and made an ECDSA handshake
// ~20 % slower - measured). The Pro failed at 5.7 kB free /
// 4.3 kB largest (top of this file). Two floors:
// - MBEDTLS_FLOOR_SESSION (10 kB) for the notify task's TLS session while
//   it runs: with the most parsed structures per byte (a ~15 kB Certificate
//   message of 46 small ECDSA certificates, docs/testing.md) lwIP's
//   buffers for the rest of the arriving chain take another ~1.4 kB after
//   the refusal - the system went to 6.26 kB with a 7 kB floor, 7.82 kB with
//   9 kB; 10 kB keeps it above 8 kB. tlsGrowth() reserves the difference to
//   BASE_RESERVE, so pages and API bodies admitted next to a session never
//   push a legitimate session under it;
// - MBEDTLS_FLOOR (7 kB, below BASE_RESERVE) for every other caller: the
//   password hash, the firmware signature check, the WiFi supplicant, the
//   DRBG - the designed operating range (admissions down to BASE_RESERVE)
//   never refuses them; only a system already outside its design does
constexpr size_t MBEDTLS_FLOOR = 7168;
constexpr size_t MBEDTLS_FLOOR_SESSION = 10240;
static_assert(MBEDTLS_FLOOR < BASE_RESERVE, "mbedTLS users outside a TLS session must work down to BASE_RESERVE");
static_assert(MBEDTLS_FLOOR_SESSION > BASE_RESERVE, "the session floor is reserved above BASE_RESERVE (tlsGrowth)");
inline bool mbedtlsAllocOk(size_t freeNow, size_t want, size_t floor)
{
    return freeNow >= want && freeNow - want >= floor;
}
// The floors in use (bench builds raise them, POST /diag/bench/floor: the
// session's to test the refusal in the middle of a handshake, the other
// callers' to test the login's "low memory" answer)
inline std::atomic<uint32_t> &mbedtlsSessionFloor()
{
    static std::atomic<uint32_t> v{MBEDTLS_FLOOR_SESSION};
    return v;
}
inline std::atomic<uint32_t> &mbedtlsOtherFloor()
{
    static std::atomic<uint32_t> v{MBEDTLS_FLOOR};
    return v;
}
// The floor for one allocation (pure, native tests): the session floor only
// for the task that runs the TLS session, while it runs (the notify task
// sets the owner around the session: NotifyTask tlsHold / tlsDone)
inline size_t floorFor(bool callerIsSessionTask, bool sessionActive, size_t sessionFloor = MBEDTLS_FLOOR_SESSION,
                       size_t otherFloor = MBEDTLS_FLOOR)
{
    return callerIsSessionTask && sessionActive ? sessionFloor : otherFloor;
}
// The task running the TLS session (nullptr = none)
inline std::atomic<void *> &tlsSessionTask()
{
    static std::atomic<void *> v{nullptr};
    return v;
}

// What a TLS session of the notify task (one at a time) may still take
// (defined below, with the TLS constants); every admission counts it
inline size_t tlsGrowth();

enum class Admit
{
    Ok,
    Busy,     // maxActive heavy responses already running
    LowMemory // not enough heap for this one next to the running ones
};

// May a heavy response with this peak and largest single allocation start
// while `active` others run? Pro idle (43,752 / 36,852): the largest page
// (home page with 20 sensors, 2 x 9,096 + 8,000 = 26.2 kB) needs 34.2 kB;
// a second streamed page next to a running one needs 32 kB
// countTls = false: the running TLS session's growth is not reserved (the
// Status page, decided by measurement)
inline Admit admit(Heap heap, size_t peak, size_t block, unsigned active, unsigned maxActive, bool countTls = true)
{
    if (active >= maxActive)
    {
        return Admit::Busy;
    }
    if (heap.free < peak + BASE_RESERVE + active * ACTIVE_GROWTH + (countTls ? tlsGrowth() : 0) ||
        heap.largest < block)
    {
        return Admit::LowMemory;
    }
    return Admit::Ok;
}

// One TLS 1.2 session (the HTTPS webhook or the SMTP TLS of the notify
// task, one at a time). The framework libraries are built with
// CONFIG_MBEDTLS_DYNAMIC_BUFFER (platformio.ini custom_sdkconfig: the
// receive buffer allocated for each record, at most one 16 kB record +
// 333 B overhead; the send buffer 1 kB; the peer certificate not kept).
// Measured on the Pro (docs/testing.md, "TLS memory budget"): a
// webhook send with a local receiver took at most 36.6 kB below the heap
// before it (own CA, ECDSA P-256), a handshake with the certificate bundle
// and the Let's Encrypt RSA chain 42.1 kB (mbedTLS itself 32.5 kB). TLS_PEAK
// 46 kB = that case + ~4 kB (one more 1.5 kB parsed certificate of a
// two-certificate CA file, the variation seen over 1,000 sends: up to
// 38.3 kB in the local RSA case). The prebuilt libraries' two fixed
// 16.7 kB record buffers did not fit the Pro's idle heap at all (its
// largest block was 30.7 kB): building with them is refused below
#if defined(ESP_PLATFORM) && !defined(CONFIG_MBEDTLS_DYNAMIC_BUFFER)
#error "TLS needs the framework libraries built with CONFIG_MBEDTLS_DYNAMIC_BUFFER (platformio.ini custom_sdkconfig)"
#endif
constexpr size_t TLS_RECORD_BUFFER = 16717;
constexpr size_t TLS_PEAK = 46000;
// The real budget of an admitted session: it starts with at
// least TLS_MIN_FREE free and mbedTLS is refused at the session floor, so
// the session (with lwIP's buffers for it) can take TLS_MIN_FREE -
// MBEDTLS_FLOOR_SESSION = 43,760 B, not the full TLS_PEAK; the largest
// measured need is 42.1 kB (bundle + Let's Encrypt RSA), 1.7 kB below it.
// Allocations of other tasks during the handshake are admitted against
// tlsGrowth() and do not shrink it
constexpr size_t TLS_MIN_FREE = TLS_PEAK + BASE_RESERVE;
constexpr size_t TLS_SESSION_BUDGET = TLS_MIN_FREE - MBEDTLS_FLOOR_SESSION;
constexpr size_t TLS_MIN_BLOCK = TLS_RECORD_BUFFER + 16;
// The Status page answers during a TLS send without reserving its growth
// (decided by measurement)
constexpr bool STATUS_TLS_EXEMPT = true;

// Use with tlsHeap() (internal RAM, see the top of this file)
inline bool tlsFits(Heap heap)
{
    return heap.free >= TLS_MIN_FREE && heap.largest >= TLS_MIN_BLOCK;
}

// The free heap when the running TLS session was admitted (0 = none; the
// notify task sets and clears it). TLS evaluation: the session grows from
// ~4 kB at its start to its peak during the handshake; an API body or page
// admitted meanwhile saw only the start - with the API stress next to
// HTTPS sends the low-water went down to 7.5 kB (27 kB without TLS)
// The Status page's admission without the TLS reservation (bench builds
// switch it to measure both ways; the default is the decision)
inline std::atomic<bool> &statusTlsExempt()
{
    static std::atomic<bool> v{STATUS_TLS_EXEMPT};
    return v;
}

inline std::atomic<uint32_t> &tlsStartFree()
{
    static std::atomic<uint32_t> v{0};
    return v;
}

// After the handshake the session grows by at most one received record
// (the dynamic receive buffer, up to 16 kB + overhead) and one 1 kB send
// buffer: the reservation drops to that (0.7.0 bench: while the e-mail
// channel worked off a backlog of mails, the API's /status was refused for
// most of the time with the handshake's reservation kept for the whole
// session). The notify task sets it (TlsClient::Session::begin)
constexpr size_t TLS_AFTER_HANDSHAKE = TLS_RECORD_BUFFER + 1100;
inline std::atomic<bool> &tlsHandshaken()
{
    static std::atomic<bool> v{false};
    return v;
}

// The arithmetic (pure, native tests): start = the free heap when the
// session was admitted (0 = none), now = the free heap now. Before the
// handshake this is an approximation: every allocation of any task since
// the admission counts as taken by the session and shrinks its
// reservation (the other allocations were admitted against the
// reservation themselves; the exact figure exists in bench builds only,
// the allocation counter). After the handshake: one received record
// Both branches add the session floor's part above BASE_RESERVE
// (SESSION_FLOOR_EXTRA): an admission leaves BASE_RESERVE next
// to its own peak and this growth, so with both used up the session still
// has its floor (test_heap_guard)
constexpr size_t SESSION_FLOOR_EXTRA = MBEDTLS_FLOOR_SESSION - BASE_RESERVE;
inline size_t tlsGrowthOf(uint32_t start, bool handshaken, size_t now)
{
    if (!start)
    {
        return 0;
    }
    if (handshaken)
    {
        return TLS_AFTER_HANDSHAKE + SESSION_FLOOR_EXTRA;
    }
    const size_t used = start > now ? start - now : 0;
    return (used < TLS_PEAK ? TLS_PEAK - used : 0) + SESSION_FLOOR_EXTRA;
}

inline size_t tlsGrowth()
{
#ifdef ESP_PLATFORM
    return tlsGrowthOf(tlsStartFree().load(), tlsHandshaken().load(), heap_caps_get_free_size(MALLOC_CAP_8BIT));
#else
    return 0;
#endif
}

} // namespace HeapGuard
