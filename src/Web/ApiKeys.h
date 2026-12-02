/**
 * SMS Gateway Pro
 *
 * ApiKeys - the API keys and the cost protection settings at run time
 * (Api/ApiConfig.h is the file format): loaded from LittleFS ("/api.bin")
 * at boot, verified from the AsyncTCP task, changed from the web UI
 * through the loop task.
 *
 * - The RAM copy is guarded by a mutex held only for copies and the
 *   token comparison; it is never held across a flash write.
 * - Changes (create, revoke, settings) are written first - tmp + rename
 *   under the flash permit (lock order: the permit, then this mutex) -
 *   and applied to RAM only once on flash, so RAM and flash never
 *   disagree. Only the loop task writes (Web/LoopJobs.h); the AsyncTCP
 *   task never touches the file system.
 * - last_used is RAM only and written with the next change or by
 *   process() at most once an hour (design 5.1), so API traffic never
 *   wears the flash.
 * - A file that does not decode (damage, a newer version) is kept as
 *   /api.bin.corrupt and the defaults are used: no keys (nobody gets in)
 *   and the default cost settings.
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <Arduino.h>

#include "../Api/ApiConfig.h"
#include "../Data/Logging.h"

namespace ApiKeys
{
// setup(), after the file system is mounted
void begin(Logger &logger);

// --- any task --------------------------------------------------------------------------------
struct Auth
{
    int slot = -1;
    uint32_t uid = 0;
    uint8_t scopes = 0;
    uint32_t hourLimit = 0, dayLimit = 0;
};
// The key of a presented token (constant time over the table); false = none
bool verify(const char *token, size_t len, Auth &out);
// The key in slot is still the one verified (not revoked / replaced since)
bool current(int slot, uint32_t uid, Auth &out);
// A request of the key was served (last_used, RAM)
void touch(int slot);
void cost(Api::CostSettings &out);
Api::Config snapshot(); // hashes included (never shown)
// Keys in use and the global limits (the Status page: no Config copy on the AsyncTCP stack)
void summary(unsigned &keys, uint32_t &globalHour, uint32_t &globalDay);
bool loaded();          // the file was read (or there was none)

// --- loop task (web UI jobs) -----------------------------------------------------------------
// A new key: token = its text, shown once. nullptr = done, else the reason
const char *create(const char *name, uint8_t scopes, uint32_t hourLimit, uint32_t dayLimit,
                   char token[Api::TOKEN_LEN + 1], int &slot);
const char *revoke(int slot, uint32_t uid);
const char *setLimits(int slot, uint32_t uid, uint32_t hourLimit, uint32_t dayLimit);
const char *setCost(const Api::CostSettings &c);
// Loop: last_used to flash at most hourly
void process();
} // namespace ApiKeys
