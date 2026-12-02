/**
 * SMS Gateway Pro
 *
 * TlsClient - the webhook's HTTPS session (TLS evaluation, phase 1): the
 * framework's own mbedTLS used directly over the connected lwIP socket,
 * no TLS library of its own. One session at a time, created for one send
 * and freed on every path (Connection: close); TLS 1.2 (the framework's
 * build has nothing newer), SNI, RSA and ECDSA certificates, the hardware
 * AES / SHA / MPI engines. Modes and their rules: Notify/TlsPolicy.h.
 *
 * - Bundle: the ESP x509 certificate bundle (in flash; one CA is parsed
 *   to the heap only while a chain is checked), the host name checked.
 * - CaPem: the configured CA (PEM) parsed for the session only.
 * - Pin: the server certificate's SHA-256 (DER) must equal the pin.
 * - Insecure: nothing verified.
 * - The framework's mbedTLS has no MBEDTLS_HAVE_TIME_DATE: certificate
 *   dates are checked here (every certificate of the chain, in the verify
 *   callback) while the clock is valid; without a valid clock they are not
 *   checked (Session::datesChecked() says so).
 * - Every network step has a deadline (non-blocking socket, 250 ms waits):
 *   the handshake, each write, the read of the answer.
 * - Measurements (bench): the 8-bit heap at the seven phases of a send
 *   (before / after create, during / after the handshake, during the
 *   request, after the response, after free) with the free bytes, the
 *   largest block and the minimum in the phase; the bytes mbedTLS holds
 *   (bench builds count its allocations).
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <cstddef>
#include <cstdint>

#include "TlsPolicy.h"

namespace TlsClient
{
enum PhaseId : uint8_t
{
    P_BEFORE = 0, // before anything is allocated (before the TCP connect)
    P_CREATED,    // the TCP connection and the TLS context (record buffers) set up
    P_HANDSHAKE,  // during the handshake (lowest seen)
    P_HANDSHAKEN, // after the handshake
    P_REQUEST,    // during the request (headers + body written)
    P_RESPONSE,   // after the response status line
    P_FREED,      // after everything was freed
    P_COUNT
};
const char *phaseName(uint8_t p);

struct Phase
{
    uint32_t free = 0;    // 8-bit heap free at the end of the phase
    uint32_t largest = 0; // largest free block at the end (during the handshake: the lowest sampled)
    uint32_t min = 0;     // the lowest free heap during the phase (heap_caps local minimum)
};

struct Stats
{
    Phase ph[P_COUNT];
    uint32_t connectMs = 0, handshakeMs = 0, totalMs = 0;
    uint32_t tlsPeak = 0;   // the most bytes mbedTLS held at once (bench builds; 0 = not counted)
    uint32_t tlsLeft = 0;   // bytes mbedTLS still held after free (bench builds)
    uint32_t verifyFlags = 0;
    bool datesChecked = false;
    const char *cipher = "";
};

// Phase tracking (the per-phase minimum uses the heap's local minimum
// monitor: one user at a time - this task)
// (bench builds; in a release the methods do nothing - nothing measures)
class Meter
{
  public:
    explicit Meter(Stats *s) : s_(s) {}
#if defined(SMSGW_BENCH_TESTS)
    void start();               // P_BEFORE taken, the minimum monitor started
    void mark(uint8_t phase);   // the phase ends now
    void sample(uint8_t phase); // a sample inside the phase (largest block)
    void stop();                // the monitor stopped
#else
    void start() {}
    void mark(uint8_t) {}
    void sample(uint8_t) {}
    void stop() {}
#endif
    Stats *stats() { return s_; }

  private:
    Stats *s_;
    bool on_ = false;
};

struct Params
{
    Notify::TlsMode mode = Notify::TlsMode::Bundle;
    const char *host = "";      // SNI and the name checked (bundle / CA)
    const uint8_t *pin = nullptr; // Pin: 32 bytes
    const char *caPem = nullptr;  // CaPem: NUL-terminated PEM
    uint32_t handshakeMs = 10000;
};

class Session
{
  public:
    Session();
    ~Session(); // frees everything (never closes the socket: the caller owns it)
    Session(const Session &) = delete;
    Session &operator=(const Session &) = delete;

    // Sets the session up over the connected socket fd and runs the
    // handshake. false = err says why (the session must still be deleted)
    bool begin(int fd, const Params &p, Meter *m, char *err, size_t cap);
    // Writes all of d before the deadline; false = failed / timeout
    bool writeAll(const char *d, size_t n, uint32_t deadlineMs);
    // Up to cap bytes; 0 = closed, -1 = timeout / error, -2 = no data yet (try again)
    int read(char *d, size_t cap, uint32_t waitMs);
    // close_notify (best effort) and free; idempotent
    void end();

    bool datesChecked() const;
    uint32_t verifyFlags() const;

    struct Impl;

  private:
    Impl *x_;
};

// A CA certificate file (PEM, 1-2 certificates) parsed with mbedTLS and
// checked against the clock (when valid); false = err says why
bool parseCa(const char *pem, size_t len, char *err, size_t cap);

// mbedTLS's allocator for every user (the TLS sessions, the firmware
// signature check, the WiFi supplicant): an allocation that would leave
// the 8-bit heap below the caller's floor is refused (HeapGuard::floorFor:
// MBEDTLS_FLOOR_SESSION for the task running the TLS session, while it
// runs; MBEDTLS_FLOOR, below BASE_RESERVE, for every other); bench builds
// also count the bytes held (tlsHeld / tlsPeak). setup(), before any
// mbedTLS user allocates (a block allocated before would be freed by the
// same heap_caps_free either way)
void installAllocator();
uint32_t allocRefused(); // allocations refused by the floor since boot
uint32_t tlsHeld();
uint32_t tlsPeak();
void resetPeak();

// The error text of an mbedTLS code (short, never with secrets)
void describe(int ret, char *out, size_t cap);
} // namespace TlsClient
