/**
 * SMS Gateway Pro
 *
 * Notify::TlsPolicy - the pure rules of the webhook's HTTPS client
 * (Notify/TlsClient.h does the I/O): which verification a URL and the
 * TLS settings select, the SHA-256 certificate fingerprint (pin) parsing
 * and comparison, and the certificate validity dates (the framework's
 * mbedTLS is built without MBEDTLS_HAVE_TIME_DATE, so it never checks a
 * certificate's dates itself: the client does, with these, while the
 * clock is valid).
 *
 * Modes (design 5.5), per channel (webhook https://, SMTP STARTTLS / SMTPS):
 * - bundle    verified against the ESP x509 certificate bundle (in flash),
 *             host name checked, SNI (the default)
 * - ca        verified against the uploaded CA only (PEM, 1-2
 *             certificates, at most CA_PEM_MAX bytes), host name checked
 * - pin       the server's own (leaf) certificate must have this SHA-256
 *             fingerprint, computed over the certificate's whole DER
 *             encoding (what `openssl x509 -noout -fingerprint -sha256`
 *             prints - not the SPKI); the chain, the host name and the
 *             dates are not checked (the pin names the exact certificate)
 * - insecure  no verification at all - only when the admin chose it;
 *             shown in /status and as an alarm
 * A failed verification is a failed delivery: there is never a fallback
 * from a verified mode to insecure, nor from TLS to plain.
 *
 * Also the PEM check of an uploaded CA (format and size; mbedTLS parses it
 * on the gateway when it is saved).
 *
 * Pure C++, unit-tested natively (test/test_notify_tls).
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
#include <cstring>

namespace Notify
{
enum class TlsMode : uint8_t
{
    None = 0, // http://
    Bundle,   // https://, the certificate bundle
    CaPem,    // https://, the configured CA
    Pin,      // https://, the server certificate's SHA-256 fingerprint
    Insecure, // https://, nothing verified (explicit only)
};

inline const char *tlsModeName(TlsMode m)
{
    switch (m)
    {
    case TlsMode::None:
        return "http";
    case TlsMode::Bundle:
        return "https (verified: certificate bundle)";
    case TlsMode::CaPem:
        return "https (verified: own CA)";
    case TlsMode::Pin:
        return "https (verified: certificate fingerprint)";
    case TlsMode::Insecure:
        return "https INSECURE (not verified)";
    }
    return "?";
}

// The verification the admin chose for a TLS connection (settings, one per
// channel); stored as one byte in /notify.bin
enum class TlsVerify : uint8_t
{
    Bundle = 0,   // the default
    Ca = 1,       // the uploaded CA (PEM, /notify-ca-*.pem)
    Pin = 2,      // the server certificate's SHA-256 fingerprint
    Insecure = 3, // nothing verified - explicit only
};
constexpr uint8_t TLS_VERIFY_MAX = 3;

inline const char *tlsVerifyKey(TlsVerify v)
{
    switch (v)
    {
    case TlsVerify::Bundle:
        return "bundle";
    case TlsVerify::Ca:
        return "ca";
    case TlsVerify::Pin:
        return "pin";
    case TlsVerify::Insecure:
        return "insecure";
    }
    return "?";
}

// The mode of a connection: no TLS, or TLS with the chosen verification
inline TlsMode tlsMode(bool tls, TlsVerify v)
{
    if (!tls)
    {
        return TlsMode::None;
    }
    switch (v)
    {
    case TlsVerify::Ca:
        return TlsMode::CaPem;
    case TlsVerify::Pin:
        return TlsMode::Pin;
    case TlsVerify::Insecure:
        return TlsMode::Insecure;
    case TlsVerify::Bundle:
        break;
    }
    return TlsMode::Bundle;
}

// The clock rule (design 5.5): the verified modes check the certificates'
// validity dates and so wait for a valid clock (NTP) - a deferral, not a
// failure; the pin names the exact certificate and insecure checks
// nothing, so they never wait
inline bool needsClock(TlsMode m)
{
    return m == TlsMode::Bundle || m == TlsMode::CaPem;
}

constexpr size_t FINGERPRINT_BYTES = 32;

inline int hexNibble(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    return -1;
}

// A SHA-256 fingerprint as 64 hex digits, optionally with ':' (or space)
// between the byte pairs, as `openssl x509 -fingerprint -sha256` prints it
// (the "sha256 Fingerprint=" / "SHA256:" prefix is accepted too;
// whitespace around it is ignored).
// false = not exactly 32 bytes of hex
inline bool parseFingerprint(const char *in, uint8_t out[FINGERPRINT_BYTES])
{
    if (!in)
    {
        return false;
    }
    // surrounding whitespace (a pasted line with its line end) is ignored
    auto ws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (ws(*in))
    {
        in++;
    }
    size_t len = strlen(in);
    while (len && ws(in[len - 1]))
    {
        len--;
    }
    char buf[128];
    if (len >= sizeof(buf))
    {
        return false;
    }
    memcpy(buf, in, len);
    buf[len] = '\0';
    const char *s = buf;
    // optional prefixes, case-insensitive
    static const char *const prefixes[] = {"sha256 fingerprint=", "sha256:"};
    for (const char *p : prefixes)
    {
        size_t i = 0;
        while (p[i] && s[i] && (s[i] | 0x20) == (p[i] | 0x20))
        {
            i++;
        }
        if (!p[i])
        {
            s += i;
            break;
        }
    }
    // The separator (if any) is the character after the first pair and
    // then stands between every pair
    const char sep = (s[0] && s[1] && (s[2] == ':' || s[2] == ' ')) ? s[2] : 0;
    size_t n = 0;
    while (*s)
    {
        if (n == FINGERPRINT_BYTES)
        {
            return false; // trailing characters
        }
        if (n && sep)
        {
            if (*s != sep)
            {
                return false;
            }
            s++;
        }
        const int hi = hexNibble(s[0]);
        const int lo = hi < 0 ? -1 : hexNibble(s[1]);
        if (hi < 0 || lo < 0)
        {
            return false;
        }
        out[n++] = (uint8_t)(hi << 4 | lo);
        s += 2;
    }
    return n == FINGERPRINT_BYTES;
}

// Constant time (the fingerprint is public, but no early exit costs nothing)
inline bool fingerprintEqual(const uint8_t a[FINGERPRINT_BYTES], const uint8_t b[FINGERPRINT_BYTES])
{
    uint8_t d = 0;
    for (size_t i = 0; i < FINGERPRINT_BYTES; i++)
    {
        d |= (uint8_t)(a[i] ^ b[i]);
    }
    return d == 0;
}

// --- certificate dates -------------------------------------------------------------------------

// An X.509 time (UTC), as mbedtls_x509_time holds it
struct CertTime
{
    int year, mon, day, hour, min, sec;
};

// Seconds since 1970 (UTC) of a civil date-time; -1 = out of range
inline int64_t certEpoch(const CertTime &t)
{
    if (t.year < 1950 || t.year > 9999 || t.mon < 1 || t.mon > 12 || t.day < 1 || t.day > 31 || t.hour < 0 ||
        t.hour > 23 || t.min < 0 || t.min > 59 || t.sec < 0 || t.sec > 60)
    {
        return -1;
    }
    // days from civil (H. Hinnant)
    const int y = t.year - (t.mon <= 2 ? 1 : 0);
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned mp = (unsigned)(t.mon + (t.mon > 2 ? -3 : 9));
    const unsigned doy = (153 * mp + 2) / 5 + (unsigned)t.day - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const int64_t days = (int64_t)era * 146097 + (int64_t)doe - 719468;
    return days * 86400 + t.hour * 3600 + t.min * 60 + t.sec;
}

constexpr uint32_t DATE_EXPIRED = 1; // not after < now
constexpr uint32_t DATE_FUTURE = 2;  // not before > now

// Which date checks fail at `now` (epoch s); 0 = valid. A date that
// cannot be read counts as failing both ways
inline uint32_t certDateFlags(const CertTime &notBefore, const CertTime &notAfter, int64_t now)
{
    const int64_t from = certEpoch(notBefore), to = certEpoch(notAfter);
    uint32_t f = 0;
    if (to < 0 || now > to)
    {
        f |= DATE_EXPIRED;
    }
    if (from < 0 || now < from)
    {
        f |= DATE_FUTURE;
    }
    return f;
}

// The date check of one certificate of a chain (the verify callback):
// done only in the verified modes and only with a valid clock (the clock
// rule holds the verified modes before the connection without one); the
// pin names the exact certificate and insecure checks nothing. The trust
// anchor's own dates (a CA of the bundle, the uploaded CA) are not part of
// the chain the server sends and are not checked - mbedTLS does not check
// them either; an expired root in the bundle is rare (it is renewed with
// the firmware), an uploaded CA is checked when it is saved
struct DateCheck
{
    bool checked;
    uint32_t flags; // DATE_EXPIRED / DATE_FUTURE
};
// STARTTLS: bytes the server sent after its 220 and before the handshake
// would be read as if they had come through TLS (RFC 3207 5): refused
inline const char *startTlsGuard(size_t bufferedUnread)
{
    return bufferedUnread ? "TLS: the server sent data before the handshake" : nullptr;
}

// An IP address URL: no SNI (RFC 6066 allows DNS names only); in the
// verified modes the certificate must carry the address as an iPAddress
// subjectAltName (4 bytes)
inline bool sanIpMatches(const uint8_t *san, size_t len, const uint8_t ip[4])
{
    return san && len == 4 && san[0] == ip[0] && san[1] == ip[1] && san[2] == ip[2] && san[3] == ip[3];
}

inline DateCheck certDateCheck(TlsMode m, int64_t now, const CertTime &notBefore, const CertTime &notAfter)
{
    if ((m != TlsMode::Bundle && m != TlsMode::CaPem) || now <= 0)
    {
        return {false, 0};
    }
    return {true, certDateFlags(notBefore, notAfter, now)};
}

// --- the uploaded CA (PEM) ---------------------------------------------------------------------

// One RSA-4096 root is ~1.9 kB as PEM, an ECDSA P-384 root ~0.8 kB: 4 kB
// holds a root and an intermediate. Each parsed certificate costs ~1.5 kB
// of heap during a session (measured on the board)
constexpr size_t CA_PEM_MAX = 4096;
constexpr size_t CA_CERTS_MAX = 2;

// nullptr = a well-formed PEM file of 1..CA_CERTS_MAX certificates (only
// CERTIFICATE blocks, base64 bodies, printable ASCII + CR / LF / tab
// outside them); *certs = how many
inline const char *checkPem(const char *s, size_t n, size_t *certs = nullptr)
{
    static const char BEGIN[] = "-----BEGIN CERTIFICATE-----";
    static const char END[] = "-----END CERTIFICATE-----";
    const size_t bl = sizeof(BEGIN) - 1, el = sizeof(END) - 1;
    if (certs)
    {
        *certs = 0;
    }
    if (n == 0)
    {
        return "the CA certificate is empty";
    }
    if (n > CA_PEM_MAX)
    {
        return "the CA file is larger than 4096 bytes (one root and at most one intermediate)";
    }
    size_t count = 0, i = 0;
    for (;;)
    {
        // between the blocks: whitespace only
        while (i < n && (s[i] == '\r' || s[i] == '\n' || s[i] == ' ' || s[i] == '\t'))
        {
            i++;
        }
        if (i == n)
        {
            break;
        }
        if (n - i < bl || memcmp(s + i, BEGIN, bl) != 0)
        {
            return "not a PEM certificate (expected -----BEGIN CERTIFICATE-----)";
        }
        i += bl;
        size_t b64 = 0;
        bool pad = false;
        for (;;)
        {
            if (i == n)
            {
                return "a PEM certificate without its -----END CERTIFICATE----- line";
            }
            const char c = s[i];
            if (c == '-')
            {
                if (n - i < el || memcmp(s + i, END, el) != 0)
                {
                    return "not a PEM certificate (a broken END line)";
                }
                i += el;
                break;
            }
            if (c == '\r' || c == '\n')
            {
                i++;
                continue;
            }
            const bool alnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
            if (c == '=')
            {
                pad = true;
            }
            else if ((!alnum && c != '+' && c != '/') || pad)
            {
                return "a PEM certificate with characters that are not base64";
            }
            b64++;
            i++;
        }
        if (b64 < 64 || b64 % 4 != 0)
        {
            return "a PEM certificate whose base64 body is too short or cut";
        }
        if (++count > CA_CERTS_MAX)
        {
            return "more than two certificates in the CA file";
        }
    }
    if (!count)
    {
        return "no certificate in the CA file";
    }
    if (certs)
    {
        *certs = count;
    }
    return nullptr;
}
} // namespace Notify
