/**
 * SMS Gateway Pro
 *
 * ConfigManager - see ConfigManager.h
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

#include "ConfigManager.h"

#include <LittleFS.h>
#include <memory>
#include <new>

#include "../Hardware/FlashPermit.h"
#include "FileSystem.h"
#include "../Network/ApPassphrase.h"
#include "../Security/SecureRandom.h"
#include "../config.h"

static const char TMP_FILE[] = CONFIG_FILE ".tmp";
static const char CORRUPT_FILE[] = CONFIG_FILE ".corrupt";

ConfigManager::ConfigManager(Logger &log) : logger(log) {}

void ConfigManager::begin()
{
    FlashWriteGuard guard; // the recovery below may rename / remove files
    {
        // Created on the first boot
        prefsOk = prefs.begin("smsgw", false);
        if (!prefsOk)
        {
            logger.error("NVS (Preferences) could not be opened - password and PIN flag not available");
        }
    }
    if (prefsOk)
    {
        String h = prefs.isKey("adminPwd") ? prefs.getString("adminPwd", "") : String();
        if (h.length() < HASH_CAPACITY)
        {
            std::lock_guard<std::mutex> lock(mtx);
            ConfigCodec::copy(hash, sizeof(hash), h.c_str());
        }
        pinBad = prefs.getBool("pinBad", false);
        String pass = prefs.isKey("apPass") ? prefs.getString("apPass", "") : String();
        if (ApPassphrase::valid(pass.c_str()))
        {
            std::lock_guard<std::mutex> lock(mtx);
            ConfigCodec::copy(apPass, sizeof(apPass), pass.c_str());
        }
    }
    if (prefsOk && apPass[0] == '\0')
    {
        // First start (or an unreadable value): the recovery AP's passphrase
        newApPassphrase();
    }
    if (!FileSystem::mounted())
    {
        std::lock_guard<std::mutex> lock(mtx);
        note = "storage not mounted - defaults, settings cannot be saved";
        logger.error("Settings: " + note);
        return;
    }

    // A reset between the fallback remove and the rename (see writeFile)
    if (!LittleFS.exists(CONFIG_FILE) && LittleFS.exists(TMP_FILE))
    {
        logger.warning("Settings: taking " + String(TMP_FILE) + " (the last save was interrupted)");
        LittleFS.rename(TMP_FILE, CONFIG_FILE);
    }
    else if (LittleFS.exists(TMP_FILE))
    {
        LittleFS.remove(TMP_FILE); // a save that never reached its rename
    }

    ConfigCodec::Settings loaded;
    String result;
    File f = LittleFS.open(CONFIG_FILE, "r");
    if (!f)
    {
        result = "no settings file - defaults";
        logger.info("Settings: no " + String(CONFIG_FILE) + " - defaults (first start)");
    }
    else
    {
        const size_t size = f.size();
        std::unique_ptr<char[]> text(new (std::nothrow) char[ConfigCodec::MAX_TEXT + 1]);
        size_t n = 0;
        if (text && size <= ConfigCodec::MAX_TEXT)
        {
            n = f.readBytes(text.get(), ConfigCodec::MAX_TEXT);
        }
        f.close();
        char why[96];
        int version = 0;
        ConfigCodec::Decode d = ConfigCodec::Decode::NoMemory;
        if (!text)
        {
            d = ConfigCodec::Decode::NoMemory;
        }
        else if (size > ConfigCodec::MAX_TEXT || n != size)
        {
            d = ConfigCodec::Decode::Corrupt;
            why[0] = '\0';
        }
        else
        {
            d = ConfigCodec::decode(text.get(), n, loaded, why, sizeof(why), &version);
            if (version > ConfigCodec::VERSION)
            {
                logger.warning("Settings: written by a newer firmware (settings version " + String(version) +
                               ") - the known fields are used");
            }
        }
        switch (d)
        {
        case ConfigCodec::Decode::Ok:
            logger.info("Settings loaded");
            break;
        case ConfigCodec::Decode::Repaired:
            result = String("invalid fields reset to defaults: ") + why;
            logger.warning("Settings: " + result);
            break;
        case ConfigCodec::Decode::NoMemory:
            loaded = ConfigCodec::Settings();
            result = "not loaded (no memory) - defaults until the next start";
            logger.error("Settings: " + result);
            break;
        case ConfigCodec::Decode::Corrupt:
            loaded = ConfigCodec::Settings();
            LittleFS.remove(CORRUPT_FILE);
            if (LittleFS.rename(CONFIG_FILE, CORRUPT_FILE))
            {
                result = "the settings file was damaged - kept as " + String(CORRUPT_FILE) + ", defaults used";
            }
            else
            {
                result = "the settings file was damaged (could not be moved aside) - defaults used";
            }
            logger.error("Settings: " + result);
            break;
        }
    }
    std::lock_guard<std::mutex> lock(mtx);
    current = loaded;
    note = result;
}

ConfigCodec::Settings ConfigManager::settings()
{
    std::lock_guard<std::mutex> lock(mtx);
    return current;
}

bool ConfigManager::writeFile(const ConfigCodec::Settings &s)
{
    std::unique_ptr<char[]> text(new (std::nothrow) char[ConfigCodec::MAX_TEXT + 1]);
    const size_t n = text ? ConfigCodec::encode(s, text.get(), ConfigCodec::MAX_TEXT + 1) : 0;
    if (n == 0)
    {
        logger.error("Settings could not be encoded (memory) - not saved");
        return false;
    }
    File f = LittleFS.open(TMP_FILE, "w");
    if (!f)
    {
        logger.error("Settings: cannot write " + String(TMP_FILE));
        return false;
    }
    const size_t written = f.write(reinterpret_cast<const uint8_t *>(text.get()), n);
    f.close();
    File check = LittleFS.open(TMP_FILE, "r");
    const size_t onFlash = check ? check.size() : 0;
    if (check)
    {
        check.close();
    }
    if (written != n || onFlash != n)
    {
        LittleFS.remove(TMP_FILE);
        logger.error("Settings: writing " + String(TMP_FILE) + " failed (file system full?)");
        return false;
    }
    // LittleFS renames over an existing file atomically; the remove is only
    // a fallback (a reset in between is recovered by begin())
    if (!LittleFS.rename(TMP_FILE, CONFIG_FILE))
    {
        LittleFS.remove(CONFIG_FILE);
        if (!LittleFS.rename(TMP_FILE, CONFIG_FILE))
        {
            logger.error("Settings: replacing " + String(CONFIG_FILE) + " failed");
            return false;
        }
    }
    return true;
}

const char *ConfigManager::save(const ConfigCodec::Settings &next)
{
    if (const char *e = ConfigCodec::check(next))
    {
        return e;
    }
    if (!FileSystem::mounted())
    {
        return "The storage is not mounted - format it on the System page first";
    }
    FlashWriteGuard guard; // lock order: flash permit before mtx
    if (!writeFile(next))
    {
        return "Saving the settings failed";
    }
    FileSystem::refresh();
    std::lock_guard<std::mutex> lock(mtx);
    current = next;
    note = "";
    return nullptr;
}

String ConfigManager::adminHash()
{
    std::lock_guard<std::mutex> lock(mtx);
    return String(hash);
}

bool ConfigManager::hasAdminPassword()
{
    std::lock_guard<std::mutex> lock(mtx);
    return hash[0] != '\0';
}

String ConfigManager::apPassphrase()
{
    std::lock_guard<std::mutex> lock(mtx);
    return String(apPass);
}

bool ConfigManager::hasApPassphrase()
{
    std::lock_guard<std::mutex> lock(mtx);
    return apPass[0] != '\0';
}

bool ConfigManager::newApPassphrase()
{
    if (!prefsOk)
    {
        return false;
    }
    char pass[ApPassphrase::LENGTH + 1];
    if (!ApPassphrase::generate([](uint32_t &v) { return SecureRandom::u32(v); }, pass))
    {
        logger.error("Recovery access point: no secure random numbers - no passphrase");
        return false;
    }
    FlashWriteGuard guard;
    const bool ok = prefs.putString("apPass", pass) == ApPassphrase::LENGTH && prefs.getString("apPass", "") == pass;
    if (ok)
    {
        std::lock_guard<std::mutex> lock(mtx);
        ConfigCodec::copy(apPass, sizeof(apPass), pass);
        logger.info("Recovery access point: new passphrase generated");
    }
    else
    {
        logger.error("Recovery access point: the new passphrase could not be saved");
    }
    memset(pass, 0, sizeof(pass));
    return ok;
}

bool ConfigManager::setAdminHash(const String &h)
{
    if (h.length() >= HASH_CAPACITY || !prefsOk)
    {
        return false;
    }
    FlashWriteGuard guard;
    bool ok;
    if (h.length() == 0)
    {
        ok = !prefs.isKey("adminPwd") || prefs.remove("adminPwd");
    }
    else
    {
        ok = prefs.putString("adminPwd", h) == h.length() && prefs.getString("adminPwd", "") == h;
    }
    // RAM follows only a successful write
    if (ok)
    {
        std::lock_guard<std::mutex> lock(mtx);
        ConfigCodec::copy(hash, sizeof(hash), h.c_str());
    }
    return ok;
}

bool ConfigManager::pinRejected()
{
    std::lock_guard<std::mutex> lock(mtx);
    return pinBad;
}

bool ConfigManager::setPinRejected(bool rejected)
{
    if (!prefsOk)
    {
        return false;
    }
    FlashWriteGuard guard;
    const bool ok = prefs.putBool("pinBad", rejected) == 1 && prefs.getBool("pinBad", !rejected) == rejected;
    if (ok)
    {
        std::lock_guard<std::mutex> lock(mtx);
        pinBad = rejected;
    }
    return ok;
}

String ConfigManager::posixTimezone()
{
    std::lock_guard<std::mutex> lock(mtx);
    const int i = TimeZones::find(current.timezone);
    return String(i >= 0 ? TimeZones::ZONES[i].posix : TimeZones::ZONES[TimeZones::find(TimeZones::DEFAULT_NAME)].posix);
}

String ConfigManager::loadNote()
{
    std::lock_guard<std::mutex> lock(mtx);
    return note;
}
