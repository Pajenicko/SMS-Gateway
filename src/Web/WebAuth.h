/**
 * SMS Gateway Pro
 *
 * Web interface login header file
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

#pragma once

#include <Arduino.h>
#include <ESPAsyncWebServer.h>
#include "../Data/Logging.h"
#include "../Storage/ConfigManager.h"
#include "LoginThrottle.h"
#include "PasswordCheck.h"

/**
 * Admin password and login sessions of the web interface
 *
 * The password is stored as PBKDF2-HMAC-SHA256 with a random salt. Without a
 * stored password (fresh flash, or an update from a version without login)
 * an empty password logs in and the user must set one before anything else.
 *
 * Sessions are random tokens in an HttpOnly, SameSite=Strict cookie, kept in
 * RAM (a restart logs everyone out). Repeated wrong passwords lock the
 * login for a while - per client address, so others are not locked out.
 *
 * Tasks: login, checks and the session table run in the AsyncTCP task; a new
 * password is hashed and saved by the loop task (Web/LoopJobs.h), which then
 * replaces the sessions (replaceSessions()). The password hash lives in NVS
 * (Storage/ConfigManager.h).
 *
 * Taken over from the expLORA gateway firmware.
 */
class WebAuth
{
public:
    static constexpr size_t MIN_PASSWORD_LENGTH = 8;
    static constexpr size_t MAX_PASSWORD_LENGTH = 64;

    WebAuth(ConfigManager &config, Logger &log);

    bool hasPassword() const;

    // Login: checks the password (empty when none is set), creates a session
    // and returns its token; empty token on failure, retryAfterS set when
    // the login is locked
    // lowMemory = true: the password could not be checked (the hash was
    // refused memory) - not counted as a failed attempt; answer 503
    String login(AsyncWebServerRequest *request, const String &password, unsigned long &retryAfterS,
                 bool &lowMemory);

    // Session cookie of the request is valid (refreshes its idle timer)
    bool isAuthorized(AsyncWebServerRequest *request);

    void logout(AsyncWebServerRequest *request);

    // Tag of the request's login session (64-bit hash of its token), 0 when
    // the request has no valid session. Binds a firmware confirmation to the
    // session that installed the image; a new login gets another tag
    uint64_t sessionTag(AsyncWebServerRequest *request);

    // AsyncTCP task: checks a password change (the current password when one
    // is set, the throttle, length, confirmation). Returns an error, empty
    // when the new password may be saved; lowMemory = true: the current
    // password could not be checked (not counted; answer 503)
    String checkPasswordChange(AsyncWebServerRequest *request, const String &current, const String &password,
                               const String &confirm, bool &lowMemory);
    static constexpr const char *LOW_MEMORY_TEXT = "Low memory - the password could not be checked, try again in a few seconds";

    // Loop task: PBKDF2 hash of a new password ("" = failed)
    static String hashNewPassword(const String &password);

    // A random session token (the cookie of the next session)
    static String newToken();

    // Loop task, after a password was saved (or a save failed): every
    // session ends, token becomes the only one (the admin who changed it)
    void replaceSessions(const String &token, bool endOthers);

    // Recovery over the serial console (physical access, loop task)
    void resetPassword();

    // The form token of the request's session ("" = no valid session):
    // every state-changing form of the pages carries it (Web/WebForms.h)
    String formToken(AsyncWebServerRequest *request);
    // The posted token belongs to the request's session (constant time)
    bool formTokenOk(AsyncWebServerRequest *request, const char *posted);

    // "Set-Cookie" value for a session token (empty token clears the cookie)
    static String cookieFor(const String &token);

private:
    struct Session
    {
        char token[33];
        char form[33];     // the session's form token (CSRF, Web/WebForms.h)
        uint64_t lastUsed; // ms since boot (64-bit: no wrap)
    };

    static constexpr size_t MAX_SESSIONS = 4;
    static constexpr uint64_t SESSION_IDLE_TIMEOUT = 24ULL * 3600 * 1000;

    ConfigManager &config;
    Logger &logger;

    Session sessions[MAX_SESSIONS] = {};
    portMUX_TYPE lock = portMUX_INITIALIZER_UNLOCKED;
    LoginThrottle throttle; // wrong passwords (AsyncTCP task only)

    static uint64_t nowMs();
    static uint32_t clientIp(AsyncWebServerRequest *request);
    void recordFailure(uint32_t ip);

    PasswordCheck verifyPassword(const String &password) const;
    // ran = false: the hash could not run (low memory)
    static String hashPassword(const String &password, const String &saltHex, bool *ran = nullptr);
    static String randomHex(size_t bytes);
    static String sessionToken(AsyncWebServerRequest *request);
    String createSession();
    void addSession(const String &token);
    void endAllSessions();
};
