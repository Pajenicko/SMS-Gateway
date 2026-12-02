/**
 * SMS Gateway Pro
 *
 * Notify::Config - the settings of the webhook and the e-mail (SMTP)
 * channel (design 5.5, 5.7), their validation and the file format
 * ("/notify.bin": magic, version, CRC-32; written tmp + rename under the
 * flash permit by Notify/NotifySettings.h).
 *
 * - Webhook URL: http:// or https:// (TLS evaluation, Notify/TlsClient.h:
 *   https is verified against the certificate bundle unless the bench
 *   settings choose another mode); no user info, no fragment, host name or
 *   IPv4, port 1-65535 (default 80 / 443). The URL is used as given (no
 *   redirects followed).
 * - Nothing that reaches a protocol line may carry CR, LF or another
 *   control character: the URL, the SMTP host and EHLO name, the
 *   addresses, the user name, the password and the subject template are
 *   refused with such characters (header / command injection). Text that
 *   comes from an SMS is encoded by the mail composer instead (Mail.h).
 * - The webhook secret: 16-64 printable ASCII characters without spaces
 *   (generated on the gateway or entered by the admin); the SMTP password
 *   is write-only in the UI (never shown again) and travels unencrypted
 *   (plain SMTP: the page says so).
 *
 * Pure C++, unit-tested natively (test/test_notify_units).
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
#include <cstdio>
#include <cstring>

#include "../Store/Bytes.h"
#include "Events.h"
#include "TlsPolicy.h"

namespace Notify
{
constexpr size_t URL_MAX = 160;
constexpr size_t HOST_MAX = 63;
constexpr size_t SECRET_MIN = 16;
constexpr size_t SECRET_MAX = 64;
constexpr size_t ADDR_MAX = 96;
constexpr size_t RCPT_MAX = 4;
constexpr size_t USER_MAX = 64;
constexpr size_t PASS_MAX = 64;
constexpr size_t SUBJECT_MAX = 96; // bytes of UTF-8
constexpr uint16_t HEARTBEAT_MAX_MIN = 1440;
constexpr uint16_t RATE_MAX = 1000;
constexpr const char *DEFAULT_SUBJECT = "[SMS gateway] {event} {from}";

// Extra request headers of the webhook (e.g. Authorization for the
// receiver): at most HEADERS_MAX, each name a token of at most 32 and each
// value at most 128 characters, all names + values at most 256 bytes (the
// request head is one 1 kB static buffer: the fixed headers take at most 482 B
// with the longest URL, so 256 B + ": " / CRLF per header fit)
constexpr size_t HEADERS_MAX = 4;
constexpr size_t HEADER_NAME_MAX = 32;
constexpr size_t HEADER_VALUE_MAX = 128;
constexpr size_t HEADERS_BYTES_MAX = 256;

struct HttpHeader
{
    char name[HEADER_NAME_MAX + 1] = "";
    char value[HEADER_VALUE_MAX + 1] = ""; // secret-like: never shown again, never logged
};

// TLS of one channel (webhook https://, SMTP STARTTLS / SMTPS)
struct TlsSettings
{
    uint8_t verify = (uint8_t)TlsVerify::Bundle; // TlsVerify
    bool pinSet = false;
    uint8_t pin[FINGERPRINT_BYTES] = {}; // SHA-256 of the server certificate's DER
    uint16_t caLen = 0;                  // the stored CA file's length (0 = none)
};

// The e-mail channel's transport
enum class SmtpSecurity : uint8_t
{
    Plain = 0,    // no TLS (an internal relay; shown as a warning)
    StartTls = 1, // EHLO, STARTTLS, TLS, EHLO again (587) - the default
    Smtps = 2,    // TLS from the first byte (465)
};
constexpr uint8_t SMTP_SECURITY_MAX = 2;

inline const char *smtpSecurityKey(SmtpSecurity s)
{
    return s == SmtpSecurity::Plain ? "plain" : s == SmtpSecurity::Smtps ? "smtps" : "starttls";
}

struct Config
{
    // webhook
    bool whEnabled = false;
    char url[URL_MAX + 1] = "";
    char secret[SECRET_MAX + 1] = "";
    uint8_t whEvents = F_ALL;
    uint16_t heartbeatMin = 0; // 0 = off
    TlsSettings whTls;          // for an https:// URL
    HttpHeader headers[HEADERS_MAX];
    // e-mail
    bool smtpEnabled = false;
    char host[HOST_MAX + 1] = "";
    uint16_t port = 587;
    uint8_t smtpSec = (uint8_t)SmtpSecurity::StartTls; // SmtpSecurity
    TlsSettings smtpTls;
    // AUTH over a connection without TLS (the password readable on the
    // network): only when set explicitly (default off; 0.6.0 settings with a
    // user name are migrated with it on, design 5.7)
    bool authPlain = false;
    char ehlo[HOST_MAX + 1] = "sms-gateway";
    char from[ADDR_MAX + 1] = "";
    char rcpt[RCPT_MAX][ADDR_MAX + 1] = {};
    char user[USER_MAX + 1] = ""; // "" = no AUTH
    char pass[PASS_MAX + 1] = "";
    uint8_t smtpEvents = F_RECEIVED | F_SYSTEM;
    char subject[SUBJECT_MAX + 1] = "";
    uint16_t ratePerHour = 30; // 0 = no limit
    bool includeText = true;   // the SMS text in the mail
    bool fullNumber = true;    // the sender's full number (false: masked)
};

// --- validation ------------------------------------------------------------------------------

// Printable ASCII only (0x21..0x7E; space too when allowSpace)
inline bool printableAscii(const char *s, bool allowSpace)
{
    for (; *s; s++)
    {
        const unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c > 0x7E || (c == ' ' && !allowSpace))
        {
            return false;
        }
    }
    return true;
}

// UTF-8 without control characters (C0, DEL, C1) and well-formed
inline bool cleanUtf8(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    while (*p)
    {
        const unsigned char c = *p;
        if (c < 0x80)
        {
            if (c < 0x20 || c == 0x7F)
            {
                return false;
            }
            p++;
            continue;
        }
        size_t n;
        uint32_t cp;
        if ((c & 0xE0) == 0xC0)
        {
            n = 1;
            cp = c & 0x1F;
        }
        else if ((c & 0xF0) == 0xE0)
        {
            n = 2;
            cp = c & 0x0F;
        }
        else if ((c & 0xF8) == 0xF0)
        {
            n = 3;
            cp = c & 0x07;
        }
        else
        {
            return false;
        }
        for (size_t i = 1; i <= n; i++)
        {
            if ((p[i] & 0xC0) != 0x80)
            {
                return false;
            }
            cp = cp << 6 | (p[i] & 0x3F);
        }
        const uint32_t minCp = n == 1 ? 0x80 : n == 2 ? 0x800 : 0x10000;
        if (cp < minCp || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF) || (cp >= 0x80 && cp < 0xA0))
        {
            return false;
        }
        p += n + 1;
    }
    return true;
}

// A host name (RFC 1123 labels) or a dotted IPv4 address
inline bool validHost(const char *h)
{
    const size_t n = strlen(h);
    if (n == 0 || n > HOST_MAX || h[0] == '.' || h[n - 1] == '.' || h[0] == '-')
    {
        return false;
    }
    size_t label = 0;
    for (size_t i = 0; i < n; i++)
    {
        const char c = h[i];
        if (c == '.')
        {
            if (label == 0 || h[i - 1] == '-')
            {
                return false;
            }
            label = 0;
            continue;
        }
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
        if (!ok || ++label > 63 || (c == '-' && label == 1))
        {
            return false;
        }
    }
    return true;
}

// Dotted IPv4 (four 0..255 parts) into out (network order bytes)
inline bool parseIpv4(const char *h, uint8_t out[4])
{
    int parts = 0;
    const char *p = h;
    while (parts < 4)
    {
        if (*p < '0' || *p > '9')
        {
            return false;
        }
        unsigned v = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9')
        {
            v = v * 10 + (unsigned)(*p - '0');
            if (++digits > 3 || v > 255)
            {
                return false;
            }
            p++;
        }
        out[parts++] = (uint8_t)v;
        if (parts < 4)
        {
            if (*p != '.')
            {
                return false;
            }
            p++;
        }
    }
    return *p == '\0';
}

// A mailbox address local@domain (no display name, no quoting, no
// comments): the characters of RFC 5322 dot-atoms only
inline bool validAddress(const char *a)
{
    const size_t n = strlen(a);
    const char *at = strchr(a, '@');
    if (n == 0 || n > ADDR_MAX || !at || at == a || strchr(at + 1, '@') || !validHost(at + 1))
    {
        return false;
    }
    static const char SPECIAL[] = "!#$%&'*+-/=?^_`{|}~.";
    for (const char *p = a; p < at; p++)
    {
        const char c = *p;
        const bool ok =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || (c && strchr(SPECIAL, c));
        if (!ok || (c == '.' && (p == a || p + 1 == at || p[1] == '.')))
        {
            return false;
        }
    }
    return true;
}

// The webhook URL, parsed
struct HttpUrl
{
    bool tls = false; // https://
    char host[HOST_MAX + 1] = "";
    uint16_t port = 80;
    char path[URL_MAX + 1] = "/"; // path + query
};

// nullptr = valid, else the reason (shown on the settings page)
inline const char *parseUrl(const char *url, HttpUrl &out)
{
    out = HttpUrl();
    const size_t n = strlen(url);
    if (n == 0)
    {
        return "the URL is empty";
    }
    if (n > URL_MAX)
    {
        return "the URL is longer than 160 characters";
    }
    if (!printableAscii(url, false))
    {
        return "the URL contains spaces or control characters";
    }
    const char *h;
    if (strncmp(url, "http://", 7) == 0)
    {
        h = url + 7;
    }
    else if (strncmp(url, "https://", 8) == 0)
    {
        h = url + 8;
        out.tls = true;
        out.port = 443;
    }
    else
    {
        return "the URL must start with http:// or https://";
    }
    const char *end = h;
    while (*end && *end != '/' && *end != '?' && *end != '#')
    {
        end++;
    }
    if (*end == '#' || strchr(url, '#'))
    {
        return "the URL must not have a #fragment";
    }
    const char *colon = nullptr;
    for (const char *p = h; p < end; p++)
    {
        if (*p == '@')
        {
            return "user names / passwords in the URL are not supported (use the secret)";
        }
        if (*p == '[')
        {
            return "IPv6 addresses are not supported";
        }
        if (*p == ':')
        {
            colon = p;
        }
    }
    const char *hostEnd = colon ? colon : end;
    const size_t hl = (size_t)(hostEnd - h);
    if (hl == 0 || hl > HOST_MAX)
    {
        return "the URL has no valid host";
    }
    memcpy(out.host, h, hl);
    out.host[hl] = '\0';
    if (!validHost(out.host))
    {
        return "the URL has no valid host";
    }
    if (colon)
    {
        unsigned long port = 0;
        const char *p = colon + 1;
        if (p == end)
        {
            return "the URL has an empty port";
        }
        for (; p < end; p++)
        {
            if (*p < '0' || *p > '9' || (port = port * 10 + (unsigned long)(*p - '0')) > 65535)
            {
                return "the URL has an invalid port";
            }
        }
        if (port == 0)
        {
            return "the URL has an invalid port";
        }
        out.port = (uint16_t)port;
    }
    if (*end)
    {
        if (*end == '?')
        {
            snprintf(out.path, sizeof(out.path), "/%s", end);
        }
        else
        {
            snprintf(out.path, sizeof(out.path), "%s", end);
        }
    }
    return nullptr;
}

// The receiver of a webhook URL: the same scheme, host (case-insensitive)
// and port; an unparsable URL is never the same
inline bool sameReceiver(const char *a, const char *b)
{
    HttpUrl x, y;
    if (parseUrl(a, x) || parseUrl(b, y) || x.tls != y.tls || x.port != y.port)
    {
        return false;
    }
    for (size_t i = 0;; i++)
    {
        char p = x.host[i], q = y.host[i];
        p = (p >= 'A' && p <= 'Z') ? (char)(p + 32) : p;
        q = (q >= 'A' && q <= 'Z') ? (char)(q + 32) : q;
        if (p != q)
        {
            return false;
        }
        if (!p)
        {
            return true;
        }
    }
}

inline const char *checkSecret(const char *s)
{
    const size_t n = strlen(s);
    if (n < SECRET_MIN || n > SECRET_MAX || !printableAscii(s, false))
    {
        return "the secret must be 16-64 printable ASCII characters without spaces";
    }
    return nullptr;
}

// RFC 9110 token characters (a header name)
inline bool tokenChar(char c)
{
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
    {
        return true;
    }
    return c && strchr("!#$%&'*+-.^_`|~", c) != nullptr;
}

inline bool sameName(const char *a, const char *b)
{
    for (; *a && *b; a++, b++)
    {
        char x = *a, y = *b;
        x = (x >= 'A' && x <= 'Z') ? (char)(x + 32) : x;
        y = (y >= 'A' && y <= 'Z') ? (char)(y + 32) : y;
        if (x != y)
        {
            return false;
        }
    }
    return *a == *b;
}

// Headers the gateway sets itself or that change the framing / the
// connection: never from the settings
inline bool reservedHeader(const char *name)
{
    static const char *const R[] = {"host",       "content-length", "content-type",      "content-encoding",
                                    "connection", "transfer-encoding", "te",               "trailer",
                                    "upgrade",    "keep-alive",     "expect",            "user-agent",
                                    "date",       "range",          "x-signature",       "x-timestamp",
                                    "x-time-valid"};
    for (const char *r : R)
    {
        if (sameName(name, r))
        {
            return true;
        }
    }
    // Proxy-Connection, Proxy-Authorization, ... (hop-by-hop / for a proxy)
    static const char P[] = "proxy-";
    for (size_t i = 0; i < sizeof(P) - 1; i++)
    {
        const char c = name[i];
        if (!c || ((c >= 'A' && c <= 'Z') ? (char)(c + 32) : c) != P[i])
        {
            return false;
        }
    }
    return true;
}

// A header that carries a credential (the page warns when it goes over http://)
inline bool credentialHeader(const char *name)
{
    return sameName(name, "authorization") || sameName(name, "cookie") || sameName(name, "x-api-key") ||
           sameName(name, "api-key");
}

// The extra webhook headers; nullptr = valid. A header with an empty name
// is unused (its value must be empty too)
inline const char *checkHeaders(const HttpHeader (&h)[HEADERS_MAX])
{
    size_t total = 0;
    for (size_t i = 0; i < HEADERS_MAX; i++)
    {
        const size_t nl = strnlen(h[i].name, HEADER_NAME_MAX + 1), vl = strnlen(h[i].value, HEADER_VALUE_MAX + 1);
        if (!nl)
        {
            if (vl)
            {
                return "a header value without its name";
            }
            continue;
        }
        if (nl > HEADER_NAME_MAX || vl > HEADER_VALUE_MAX)
        {
            return "a header name is longer than 32 or a value longer than 128 characters";
        }
        for (size_t k = 0; k < nl; k++)
        {
            if (!tokenChar(h[i].name[k]))
            {
                return "a header name may only have letters, digits and !#$%&'*+-.^_`|~";
            }
        }
        if (reservedHeader(h[i].name))
        {
            return "this header is set by the gateway (Host, Content-*, Connection, User-Agent, X-Signature, "
                   "X-Timestamp, ...)";
        }
        if (!printableAscii(h[i].value, true) || (vl && (h[i].value[0] == ' ' || h[i].value[vl - 1] == ' ')))
        {
            return "a header value must be printable ASCII (no control characters, no leading / trailing space)";
        }
        for (size_t k = 0; k < i; k++)
        {
            if (h[k].name[0] && sameName(h[k].name, h[i].name))
            {
                return "the same header name twice";
            }
        }
        total += nl + vl;
    }
    if (total > HEADERS_BYTES_MAX)
    {
        return "the headers are longer than 256 bytes together";
    }
    return nullptr;
}

// One channel's TLS settings against its transport (tls = the connection
// uses TLS); nullptr = valid
inline const char *checkTls(const TlsSettings &t, bool tls, const char *what)
{
    (void)what;
    if (t.verify > TLS_VERIFY_MAX)
    {
        return "unknown TLS verification";
    }
    if (!tls && t.verify != (uint8_t)TlsVerify::Bundle)
    {
        return "the TLS verification (CA, fingerprint, insecure) needs a TLS connection (https://, STARTTLS or "
               "SMTPS)";
    }
    if (t.verify == (uint8_t)TlsVerify::Pin && !t.pinSet)
    {
        return "the fingerprint mode needs the server certificate's SHA-256 fingerprint";
    }
    if (t.verify == (uint8_t)TlsVerify::Ca && (t.caLen == 0 || t.caLen > CA_PEM_MAX))
    {
        return "the CA mode needs an uploaded CA certificate (PEM)";
    }
    return nullptr;
}

// The whole configuration; nullptr = valid
inline const char *checkConfig(const Config &c)
{
    bool whTls = false;
    if (c.whEnabled || c.url[0])
    {
        HttpUrl u;
        if (const char *e = parseUrl(c.url, u))
        {
            return e;
        }
        whTls = u.tls;
    }
    if (const char *e = checkTls(c.whTls, whTls, "webhook"))
    {
        return e;
    }
    if (const char *e = checkHeaders(c.headers))
    {
        return e;
    }
    if (c.whEnabled)
    {
        if (const char *e = checkSecret(c.secret))
        {
            return e;
        }
    }
    else if (c.secret[0] && checkSecret(c.secret))
    {
        return checkSecret(c.secret);
    }
    if ((c.whEvents & ~F_ALL) || (c.smtpEvents & ~F_ALL))
    {
        return "unknown event classes";
    }
    if (c.heartbeatMin > HEARTBEAT_MAX_MIN || (c.heartbeatMin && c.heartbeatMin < 1))
    {
        return "the heartbeat interval must be 0 (off) or 1-1440 minutes";
    }
    if (c.host[0] && !validHost(c.host))
    {
        return "the SMTP server must be a host name or an IPv4 address";
    }
    if (c.ehlo[0] && !validHost(c.ehlo))
    {
        return "the EHLO name must be a host name";
    }
    if (c.from[0] && !validAddress(c.from))
    {
        return "the From address is not a plain address (local@domain)";
    }
    size_t rcpts = 0;
    for (const auto &r : c.rcpt)
    {
        if (r[0])
        {
            if (!validAddress(r))
            {
                return "a recipient is not a plain address (local@domain)";
            }
            rcpts++;
        }
    }
    if (!printableAscii(c.user, false) || strlen(c.user) > USER_MAX)
    {
        return "the SMTP user name must be printable ASCII without spaces";
    }
    if (!printableAscii(c.pass, true) || strlen(c.pass) > PASS_MAX)
    {
        return "the SMTP password must be printable ASCII (no control characters)";
    }
    if (c.subject[0] && (!cleanUtf8(c.subject) || strlen(c.subject) > SUBJECT_MAX))
    {
        return "the subject must be UTF-8 text without control characters (at most 96 bytes)";
    }
    if (c.ratePerHour > RATE_MAX)
    {
        return "the hourly limit must be 0-1000";
    }
    if (c.smtpSec > SMTP_SECURITY_MAX)
    {
        return "unknown SMTP security";
    }
    if (const char *e = checkTls(c.smtpTls, c.smtpSec != (uint8_t)SmtpSecurity::Plain, "e-mail"))
    {
        return e;
    }
    if (c.smtpSec == (uint8_t)SmtpSecurity::Plain && c.user[0] && !c.authPlain)
    {
        return "AUTH without TLS sends the password readable: choose STARTTLS / SMTPS, or allow AUTH without TLS "
               "explicitly";
    }
    if (c.smtpEnabled)
    {
        if (!c.host[0] || c.port == 0)
        {
            return "the SMTP server and port are needed";
        }
        if (!c.from[0] || rcpts == 0)
        {
            return "the From address and at least one recipient are needed";
        }
        if (!c.ehlo[0])
        {
            return "the EHLO name is needed";
        }
    }
    return nullptr;
}

// A list "a@x, b@y" (comma, semicolon or space separated) into the
// recipients; false = more than RCPT_MAX or an entry longer than ADDR_MAX
inline bool parseRecipients(const char *text, char (&out)[RCPT_MAX][ADDR_MAX + 1])
{
    char t[RCPT_MAX][ADDR_MAX + 1] = {};
    size_t n = 0;
    const char *p = text ? text : "";
    while (*p)
    {
        while (*p == ',' || *p == ';' || *p == ' ' || *p == '\t')
        {
            p++;
        }
        if (!*p)
        {
            break;
        }
        const char *s = p;
        while (*p && *p != ',' && *p != ';' && *p != ' ' && *p != '\t')
        {
            p++;
        }
        const size_t k = (size_t)(p - s);
        if (n >= RCPT_MAX || k > ADDR_MAX)
        {
            return false;
        }
        memcpy(t[n], s, k);
        t[n][k] = '\0';
        n++;
    }
    memcpy(out, t, sizeof(t));
    return true;
}

// --- file format -----------------------------------------------------------------------------

constexpr uint32_t CONFIG_MAGIC = 0x3146544E; // "NTF1"
// Version 2 (0.7.0): version 1's fields, then the TLS settings of both
// channels, the webhook headers, the SMTP security and the AUTH-without-TLS
// flag. A version 1 file (0.5.0 / 0.6.0) is read and migrated (decodeConfig);
// 0.6.0 reads a version 2 file as damaged: it turns both channels off and
// keeps the file as /notify.bin.corrupt, which 0.7.0 takes back
// (NotifyTask::begin)
constexpr uint16_t CONFIG_VERSION = 2;
constexpr size_t CONFIG_BYTES = 4 + 2 + 2 + sizeof(Config) + 64 + 4; // generous: fields + lengths + CRC

namespace detail
{
inline void putStr(Store::Put &p, const char *s, size_t max)
{
    const size_t n = strnlen(s, max);
    p.u8((uint8_t)n);
    p.bytes((const uint8_t *)s, n);
}
inline void putTls(Store::Put &p, const TlsSettings &t)
{
    p.u8(t.verify);
    p.u8(t.pinSet ? 1 : 0);
    p.bytes(t.pin, sizeof(t.pin));
    p.u16(t.caLen);
}
inline bool getTls(Store::Get &g, TlsSettings &t)
{
    t.verify = g.u8();
    const uint8_t f = g.u8();
    const uint8_t *pin = g.bytes(sizeof(t.pin));
    t.caLen = g.u16();
    if (!pin || f > 1)
    {
        return false;
    }
    t.pinSet = f == 1;
    memcpy(t.pin, pin, sizeof(t.pin));
    return true;
}
inline bool getStr(Store::Get &g, char *out, size_t cap)
{
    const uint8_t n = g.u8();
    const uint8_t *b = g.bytes(n);
    if (!b || n >= cap)
    {
        out[0] = '\0';
        return false;
    }
    memcpy(out, b, n);
    out[n] = '\0';
    return true;
}
} // namespace detail

inline size_t encodeConfig(const Config &c, uint8_t *out, size_t cap)
{
    Store::Put p(out, cap);
    p.u32(CONFIG_MAGIC);
    p.u16(CONFIG_VERSION);
    p.u16(0); // body length, patched below
    const size_t bodyAt = p.size();
    p.u8((uint8_t)((c.whEnabled ? 1 : 0) | (c.smtpEnabled ? 2 : 0) | (c.includeText ? 4 : 0) |
                   (c.fullNumber ? 8 : 0)));
    detail::putStr(p, c.url, URL_MAX);
    detail::putStr(p, c.secret, SECRET_MAX);
    p.u8(c.whEvents);
    p.u16(c.heartbeatMin);
    detail::putStr(p, c.host, HOST_MAX);
    p.u16(c.port);
    detail::putStr(p, c.ehlo, HOST_MAX);
    detail::putStr(p, c.from, ADDR_MAX);
    for (const auto &r : c.rcpt)
    {
        detail::putStr(p, r, ADDR_MAX);
    }
    detail::putStr(p, c.user, USER_MAX);
    detail::putStr(p, c.pass, PASS_MAX);
    p.u8(c.smtpEvents);
    detail::putStr(p, c.subject, SUBJECT_MAX);
    p.u16(c.ratePerHour);
    // version 2
    detail::putTls(p, c.whTls);
    for (const HttpHeader &h : c.headers)
    {
        detail::putStr(p, h.name, HEADER_NAME_MAX);
        detail::putStr(p, h.value, HEADER_VALUE_MAX);
    }
    p.u8(c.smtpSec);
    detail::putTls(p, c.smtpTls);
    p.u8(c.authPlain ? 1 : 0);
    if (!p.ok())
    {
        return 0;
    }
    const size_t bodyLen = p.size() - bodyAt;
    Store::putLe16(out + 6, (uint16_t)bodyLen);
    p.u32(Store::crc32(out, p.size()));
    return p.ok() ? p.size() : 0;
}

// false = not ours / damaged / invalid (the caller keeps the defaults)
inline bool decodeConfig(const uint8_t *in, size_t n, Config &c)
{
    const uint16_t version = n >= 6 ? Store::le16(in + 4) : 0;
    if (n < 12 || Store::le32(in) != CONFIG_MAGIC || (version != 1 && version != CONFIG_VERSION))
    {
        return false;
    }
    const size_t bodyLen = Store::le16(in + 6);
    if (n != 8 + bodyLen + 4 || Store::crc32(in, 8 + bodyLen) != Store::le32(in + 8 + bodyLen))
    {
        return false;
    }
    Store::Get g(in + 8, bodyLen);
    Config t;
    const uint8_t flags = g.u8();
    t.whEnabled = flags & 1;
    t.smtpEnabled = flags & 2;
    t.includeText = flags & 4;
    t.fullNumber = flags & 8;
    bool ok = detail::getStr(g, t.url, sizeof(t.url)) && detail::getStr(g, t.secret, sizeof(t.secret));
    t.whEvents = g.u8();
    t.heartbeatMin = g.u16();
    ok = ok && detail::getStr(g, t.host, sizeof(t.host));
    t.port = g.u16();
    ok = ok && detail::getStr(g, t.ehlo, sizeof(t.ehlo)) && detail::getStr(g, t.from, sizeof(t.from));
    for (auto &r : t.rcpt)
    {
        ok = ok && detail::getStr(g, r, sizeof(r));
    }
    ok = ok && detail::getStr(g, t.user, sizeof(t.user)) && detail::getStr(g, t.pass, sizeof(t.pass));
    t.smtpEvents = g.u8();
    ok = ok && detail::getStr(g, t.subject, sizeof(t.subject));
    t.ratePerHour = g.u16();
    if (version == 1)
    {
        // 0.5.0 / 0.6.0: plain SMTP (the only transport then) and AUTH as it
        // was configured - a user name meant AUTH over plain; the webhook was
        // http:// only (the TLS defaults never apply)
        t.smtpSec = (uint8_t)SmtpSecurity::Plain;
        t.authPlain = t.user[0] != '\0';
        t.whTls = TlsSettings();
        t.smtpTls = TlsSettings();
    }
    else
    {
        ok = ok && detail::getTls(g, t.whTls);
        for (HttpHeader &h : t.headers)
        {
            ok = ok && detail::getStr(g, h.name, sizeof(h.name)) && detail::getStr(g, h.value, sizeof(h.value));
        }
        t.smtpSec = g.u8();
        ok = ok && detail::getTls(g, t.smtpTls);
        const uint8_t ap = g.u8();
        ok = ok && ap <= 1;
        t.authPlain = ap == 1;
    }
    if (!ok || !g.ok() || g.left() != 0 || checkConfig(t))
    {
        return false;
    }
    c = t;
    return true;
}

// --- /notify.bin and /notify.bin.corrupt at boot ----------------------------------------------

// What NotifyTask::begin does with the settings file and the file set aside
// as damaged (by this version, or by 0.6.0 that reads version 2 as damaged):
// - /notify.bin decodes: it is used; a decodable .corrupt beside it is a
//   superseded copy (it may hold an old secret / password / header value):
//   deleted. A .corrupt that does not decode is kept (evidence).
// - /notify.bin is there but does not decode: it is set aside as .corrupt
//   (replacing an older one), the channels start off.
// - no /notify.bin: a decodable .corrupt is taken back (a downgrade to
//   0.6.0 and back); otherwise the channels start off.
enum class SettingsFiles : uint8_t
{
    Defaults,
    Use,
    UseAndDeleteCorrupt,
    SetAsideDamaged,
    TakeBack,
};

inline SettingsFiles settingsFiles(bool binExists, bool binDecodes, bool corruptExists, bool corruptDecodes)
{
    if (binExists)
    {
        if (!binDecodes)
        {
            return SettingsFiles::SetAsideDamaged;
        }
        return corruptExists && corruptDecodes ? SettingsFiles::UseAndDeleteCorrupt : SettingsFiles::Use;
    }
    return corruptExists && corruptDecodes ? SettingsFiles::TakeBack : SettingsFiles::Defaults;
}
} // namespace Notify
