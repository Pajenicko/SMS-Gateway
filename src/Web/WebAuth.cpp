/**
 * SMS Gateway Pro
 *
 * Web interface login implementation file
 *
 * Copyright Pajenicko s.r.o., Igor Sverma (C) 2026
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

#include "WebAuth.h"
#include "WebForms.h"
#include "../Security/SecureRandom.h"
#include <esp_timer.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>

// Stored as "pbkdf2$<iterations>$<salt hex>$<hash hex>"
static constexpr unsigned PBKDF2_ITERATIONS = 10000;
static constexpr size_t SALT_BYTES = 16;
static constexpr size_t HASH_BYTES = 32;
static const char SESSION_COOKIE[] = "smsgw_session";

WebAuth::WebAuth(ConfigManager &cfg, Logger &log) : config(cfg), logger(log)
{
}

bool WebAuth::hasPassword() const
{
    return config.adminHash().length() > 0;
}

// From the seeded DRBG (Security/SecureRandom.h); "" when it is not
// available - callers fail then (no session, no new password)
String WebAuth::randomHex(size_t bytes)
{
    uint8_t raw[32];
    if (bytes > sizeof(raw) || !SecureRandom::fill(raw, bytes))
    {
        Logger::error("No secure random numbers (the generator is not seeded) - no token / salt made");
        return String();
    }
    String out;
    out.reserve(bytes * 2);
    for (size_t i = 0; i < bytes; i++)
    {
        char hex[3];
        snprintf(hex, sizeof(hex), "%02x", raw[i]);
        out += hex;
    }
    memset(raw, 0, sizeof(raw));
    return out;
}

String WebAuth::hashPassword(const String &password, const String &saltHex, bool *ran)
{
    if (ran)
    {
        *ran = true;
    }
    if (saltHex.length() == 0)
    {
        return String();
    }
    uint8_t hash[HASH_BYTES];
    int rc = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256,
                                           reinterpret_cast<const unsigned char *>(password.c_str()), password.length(),
                                           reinterpret_cast<const unsigned char *>(saltHex.c_str()), saltHex.length(),
                                           PBKDF2_ITERATIONS, sizeof(hash), hash);
    if (rc != 0)
    {
        // the digest context is allocated through mbedTLS's guarded allocator:
        // a refusal (low heap) is not a wrong password (PasswordCheck.h)
        if (ran)
        {
            *ran = false;
        }
        return String();
    }
    String out = "pbkdf2$" + String(PBKDF2_ITERATIONS) + "$" + saltHex + "$";
    for (uint8_t b : hash)
    {
        char hex[3];
        snprintf(hex, sizeof(hex), "%02x", b);
        out += hex;
    }
    memset(hash, 0, sizeof(hash));
    return out;
}

PasswordCheck WebAuth::verifyPassword(const String &password) const
{
    if (!hasPassword())
    {
        return password.length() == 0 ? PasswordCheck::Match : PasswordCheck::Mismatch;
    }
    const String stored = config.adminHash();
    int first = stored.indexOf('$');
    int second = stored.indexOf('$', first + 1);
    int third = stored.indexOf('$', second + 1);
    if (first < 0 || second < 0 || third < 0)
    {
        return PasswordCheck::Mismatch;
    }
    bool ran = true;
    const String computed = hashPassword(password, stored.substring(second + 1, third), &ran);
    return comparePasswordHash(stored.c_str(), stored.length(), computed.c_str(), computed.length(), ran);
}

// Session tokens are compared in constant time (32 hex characters)
static bool sameToken(const String &token, const char *stored)
{
    if (token.length() != 32)
    {
        return false;
    }
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++)
    {
        diff |= (uint8_t)token[i] ^ (uint8_t)stored[i];
    }
    return diff == 0;
}

uint64_t WebAuth::nowMs()
{
    return (uint64_t)(esp_timer_get_time() / 1000);
}

uint32_t WebAuth::clientIp(AsyncWebServerRequest *request)
{
    return request->client() ? (uint32_t)request->client()->remoteIP() : 0;
}

void WebAuth::recordFailure(uint32_t ip)
{
    switch (throttle.recordFailure(ip, nowMs()))
    {
    case LoginThrottle::Failure::Locked:
        logger.warning("Web login locked for " + String((unsigned long)(LoginThrottle::LOCK_MS / 1000)) + " s for " +
                       IPAddress(ip).toString() + " after failed attempts");
        break;
    case LoginThrottle::Failure::First:
        // First failure only: a guessing client must not flush the log ring
        logger.warning("Web login failed from " + IPAddress(ip).toString());
        break;
    default:
        break;
    }
}

String WebAuth::createSession()
{
    String token = randomHex(16);
    addSession(token);
    return token;
}

String WebAuth::newToken()
{
    return randomHex(16);
}

void WebAuth::addSession(const String &token)
{
    if (token.length() != 32)
    {
        return;
    }
    const String form = randomHex(16);
    uint64_t now = nowMs();
    portENTER_CRITICAL(&lock);
    // Free slot, expired slot, or the least recently used one
    size_t slot = 0;
    for (size_t i = 0; i < MAX_SESSIONS; i++)
    {
        if (sessions[i].token[0] == 0 || now - sessions[i].lastUsed > SESSION_IDLE_TIMEOUT)
        {
            slot = i;
            break;
        }
        if (sessions[i].lastUsed < sessions[slot].lastUsed)
        {
            slot = i;
        }
    }
    memcpy(sessions[slot].token, token.c_str(), 32);
    sessions[slot].token[32] = 0;
    memset(sessions[slot].form, 0, sizeof(sessions[slot].form));
    if (form.length() == 32)
    {
        memcpy(sessions[slot].form, form.c_str(), 32);
    }
    sessions[slot].lastUsed = now;
    portEXIT_CRITICAL(&lock);
}

void WebAuth::replaceSessions(const String &token, bool endOthers)
{
    if (endOthers)
    {
        endAllSessions();
    }
    addSession(token);
}

void WebAuth::endAllSessions()
{
    portENTER_CRITICAL(&lock);
    memset(sessions, 0, sizeof(sessions));
    portEXIT_CRITICAL(&lock);
}

String WebAuth::login(AsyncWebServerRequest *request, const String &password, unsigned long &retryAfterS,
                      bool &lowMemory)
{
    lowMemory = false;
    uint32_t ip = clientIp(request);
    retryAfterS = throttle.lockedFor(ip, nowMs());
    if (retryAfterS > 0)
    {
        return String();
    }
    const PasswordCheck check =
        password.length() > MAX_PASSWORD_LENGTH ? PasswordCheck::Mismatch : verifyPassword(password);
    if (check == PasswordCheck::Unavailable)
    {
        lowMemory = true; // not a failed attempt: the throttle does not count it
        return String();
    }
    if (countsAsFailure(check))
    {
        recordFailure(ip);
        // Report this client's lock only (not the 1 s global throttle)
        retryAfterS = throttle.ownLockFor(ip, nowMs());
        return String();
    }
    throttle.success(ip, nowMs());
    logger.info("Web login from " + IPAddress(ip).toString());
    return createSession();
}

String WebAuth::sessionToken(AsyncWebServerRequest *request)
{
    const AsyncWebHeader *header = request->getHeader("Cookie");
    if (!header)
    {
        return String();
    }
    const String &cookies = header->value();
    String key = String(SESSION_COOKIE) + "=";
    int start = cookies.indexOf(key);
    while (start > 0 && cookies[start - 1] != ' ' && cookies[start - 1] != ';')
    {
        start = cookies.indexOf(key, start + 1);
    }
    if (start < 0)
    {
        return String();
    }
    start += key.length();
    int end = cookies.indexOf(';', start);
    return cookies.substring(start, end < 0 ? cookies.length() : end);
}

bool WebAuth::isAuthorized(AsyncWebServerRequest *request)
{
    String token = sessionToken(request);
    if (token.length() != 32)
    {
        return false;
    }
    uint64_t now = nowMs();
    bool valid = false;
    portENTER_CRITICAL(&lock);
    for (Session &session : sessions)
    {
        if (session.token[0] != 0 && sameToken(token, session.token))
        {
            if (now - session.lastUsed > SESSION_IDLE_TIMEOUT)
            {
                memset(&session, 0, sizeof(session));
            }
            else
            {
                session.lastUsed = now;
                valid = true;
            }
            break;
        }
    }
    portEXIT_CRITICAL(&lock);
    return valid;
}

uint64_t WebAuth::sessionTag(AsyncWebServerRequest *request)
{
    if (!isAuthorized(request))
    {
        return 0;
    }
    String token = sessionToken(request);
    uint64_t h = 1469598103934665603ULL; // FNV-1a 64
    for (size_t i = 0; i < token.length(); i++)
    {
        h = (h ^ (uint8_t)token[i]) * 1099511628211ULL;
    }
    return h ? h : 1;
}

String WebAuth::formToken(AsyncWebServerRequest *request)
{
    const String token = sessionToken(request);
    char form[33] = "";
    if (token.length() == 32)
    {
        const uint64_t now = nowMs();
        portENTER_CRITICAL(&lock);
        for (const Session &session : sessions)
        {
            if (session.token[0] != 0 && sameToken(token, session.token) && now - session.lastUsed <= SESSION_IDLE_TIMEOUT)
            {
                memcpy(form, session.form, sizeof(form));
                break;
            }
        }
        portEXIT_CRITICAL(&lock);
    }
    const String out(form);
    memset(form, 0, sizeof(form));
    return out;
}

bool WebAuth::formTokenOk(AsyncWebServerRequest *request, const char *posted)
{
    const String form = formToken(request);
    return WebForms::tokenMatches(posted, form.c_str());
}

void WebAuth::logout(AsyncWebServerRequest *request)
{
    String token = sessionToken(request);
    portENTER_CRITICAL(&lock);
    for (Session &session : sessions)
    {
        if (session.token[0] != 0 && sameToken(token, session.token))
        {
            memset(&session, 0, sizeof(session));
        }
    }
    portEXIT_CRITICAL(&lock);
}

String WebAuth::checkPasswordChange(AsyncWebServerRequest *request, const String &current, const String &password,
                                    const String &confirm, bool &lowMemory)
{
    lowMemory = false;
    uint32_t ip = clientIp(request);
    unsigned long retryAfter = throttle.lockedFor(ip, nowMs());
    if (retryAfter > 0)
    {
        return "Too many failed attempts - try again in " + String(retryAfter) + " s";
    }
    if (hasPassword())
    {
        const PasswordCheck check =
            current.length() > MAX_PASSWORD_LENGTH ? PasswordCheck::Mismatch : verifyPassword(current);
        if (check == PasswordCheck::Unavailable)
        {
            lowMemory = true; // not a failed attempt
            return LOW_MEMORY_TEXT;
        }
        if (countsAsFailure(check))
        {
            recordFailure(ip);
            return "The current password is wrong";
        }
    }
    if (password.length() < MIN_PASSWORD_LENGTH || password.length() > MAX_PASSWORD_LENGTH)
    {
        return "The password must have " + String(MIN_PASSWORD_LENGTH) + " to " + String(MAX_PASSWORD_LENGTH) +
               " characters";
    }
    if (password != confirm)
    {
        return "The passwords do not match";
    }
    return "";
}

String WebAuth::hashNewPassword(const String &password)
{
    return hashPassword(password, randomHex(SALT_BYTES));
}

void WebAuth::resetPassword()
{
    config.setAdminHash("");
    endAllSessions();
    logger.warning("Admin password reset from the serial console - set a new one on the next login");
}

String WebAuth::cookieFor(const String &token)
{
    String cookie = String(SESSION_COOKIE) + "=" + token + "; Path=/; HttpOnly; SameSite=Strict";
    if (token.length() == 0)
    {
        cookie += "; Max-Age=0";
    }
    return cookie;
}
