/**
 * SMS Gateway Pro
 *
 * ConfigManager - the settings (Storage/ConfigCodec.h) in /config.json and
 * the two values kept in NVS.
 *
 * - config.json is written atomically: the new text goes to config.json.tmp
 *   (written, closed, size checked) and is renamed over the old file; a
 *   reset at any point leaves the old or the new file. At load, a missing
 *   config.json with a tmp file present means a reset between the remove
 *   and the rename of a fallback replace: the tmp file is taken (it is
 *   complete - it is renamed only after it was written in full).
 * - Without a mounted file system (Storage/FileSystem.h) the defaults are
 *   used and save() refuses.
 * - A config.json that does not parse is renamed to config.json.corrupt
 *   (one kept, replacing an older one) and the defaults are used; it is
 *   kept for inspection, never read again. A file with single invalid
 *   fields is loaded with those fields at their defaults (logged).
 * - NVS (namespace "smsgw"): the admin password hash ("adminPwd"), the
 *   random WPA2 passphrase of the recovery access point ("apPass",
 *   Network/ApPassphrase.h, made at the first start) and the flag that the
 *   SIM refused the stored PIN ("pinBad"). A damaged
 *   config.json must not reset the web password, and a refused PIN is never
 *   sent again until it is changed (PUK lock).
 * - Every write takes the flash write permit (Hardware/FlashPermit.h) and
 *   runs in the loop task: the web handlers hand their changes over
 *   (Web/LoopJobs.h), the AsyncTCP task never writes flash.
 * - Readers take a copy (settings()); RAM changes only after the flash write
 *   succeeded, so RAM and flash never disagree.
 *
 * Taken over from the expLORA gateway firmware and reduced to the settings
 * of this firmware.
 *
 * Copyright Pajenicko s.r.o., Igor Sverma (C) 2025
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
#include <mutex>
#include <Preferences.h>

#include "../Data/Logging.h"
#include "ConfigCodec.h"

class ConfigManager
{
public:
    static constexpr size_t HASH_CAPACITY = 128; // "pbkdf2$10000$<32 hex>$<64 hex>" = 116

    explicit ConfigManager(Logger &log);

    // setup(), after LittleFS: loads config.json and the NVS values
    void begin();

    // A copy of the settings (any task)
    ConfigCodec::Settings settings();

    // Validates and saves (loop task only). nullptr = saved and in RAM, else
    // the reason (RAM unchanged)
    const char *save(const ConfigCodec::Settings &next);

    // Admin password hash, "" = none set (any task)
    String adminHash();
    bool hasAdminPassword();
    // Loop task only; "" removes it. false = not saved (RAM unchanged)
    bool setAdminHash(const String &hash);
    // The recovery access point's passphrase (any task); "" = none
    String apPassphrase();
    bool hasApPassphrase();
    // Loop task: a new random passphrase (false = not saved, the old one stays)
    bool newApPassphrase();

    // The SIM refused the stored PIN (any task / loop task)
    bool pinRejected();
    bool setPinRejected(bool rejected);

    // POSIX TZ string of the configured zone
    String posixTimezone();

    // Load result for the status page: "" = loaded, else what happened
    String loadNote();

private:
    Logger &logger;
    std::mutex mtx; // the fields below
    ConfigCodec::Settings current;
    char hash[HASH_CAPACITY] = "";
    char apPass[17] = "";
    bool pinBad = false;
    String note;
    Preferences prefs;
    bool prefsOk = false;

    bool writeFile(const ConfigCodec::Settings &s);
};

extern ConfigManager *configManager;
