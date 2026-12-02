/**
 * SMS Gateway Pro
 *
 * ApiKeys - see ApiKeys.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "ApiKeys.h"

#include <LittleFS.h>
#include <mutex>
#include <time.h>

#include "../Hardware/FlashPermit.h"
#include "../Security/SecureRandom.h"
#include "../Storage/FileSystem.h"
#include "../Store/StoreTask.h"

namespace ApiKeys
{
namespace
{
const char FILE_PATH[] = "/api.bin";
const char TMP_PATH[] = "/api.bin.tmp";
const char CORRUPT_PATH[] = "/api.bin.corrupt";
constexpr uint32_t FLUSH_EVERY_MS = 3600000; // last_used at most hourly (design 5.1)

Logger *log_ = nullptr;
std::mutex mtx_;
Api::Config cfg_;          // guarded by mtx_
bool dirty_ = false;       // last_used changed since the last write (mtx_)
bool loaded_ = false;
uint32_t lastFlush_ = 0;   // loop task
uint8_t resetDue_ = 0;     // loop task: key slots whose sending counters must be reset (bit = slot)
std::shared_ptr<StoreTask::Job> resetJob_[Api::MAX_KEYS]; // loop task: the reset job in flight per slot
uint32_t resetRetryAt_[Api::MAX_KEYS] = {};               // loop task: not before (millis)
constexpr uint32_t RESET_RETRY_MS = 30000;

uint32_t epochNow()
{
    const time_t t = time(nullptr);
    return t > 1700000000 ? (uint32_t)t : 0;
}

// Loop task, under the permit, mtx_ NOT held
bool writeFile(const Api::Config &c)
{
    uint8_t b[Api::CONFIG_BYTES];
    const size_t n = Api::encodeConfig(c, b, sizeof(b));
    if (!n || !FileSystem::mounted())
    {
        return false;
    }
    File f = LittleFS.open(TMP_PATH, "w");
    if (!f)
    {
        return false;
    }
    const size_t w = f.write(b, n);
    f.close();
    File check = LittleFS.open(TMP_PATH, "r");
    const size_t onFlash = check ? check.size() : 0;
    if (check)
    {
        check.close();
    }
    if (w != n || onFlash != n)
    {
        LittleFS.remove(TMP_PATH);
        return false;
    }
    if (!LittleFS.rename(TMP_PATH, FILE_PATH))
    {
        LittleFS.remove(FILE_PATH);
        if (!LittleFS.rename(TMP_PATH, FILE_PATH))
        {
            return false;
        }
    }
    return true;
}

// A change: applied to a copy, written, then made current
template <class F> const char *change(F fn)
{
    if (!FileSystem::mounted())
    {
        return "the storage is not mounted";
    }
    FlashWriteGuard guard; // lock order: permit, then mtx_
    Api::Config next;
    {
        std::lock_guard<std::mutex> l(mtx_);
        next = cfg_;
    }
    if (const char *e = fn(next))
    {
        return e;
    }
    if (!Api::validConfig(next))
    {
        return "invalid settings";
    }
    if (!writeFile(next))
    {
        log_->error("API keys: writing /api.bin failed - nothing changed");
        return "saving failed (storage) - nothing changed";
    }
    {
        std::lock_guard<std::mutex> l(mtx_);
        // last_used of the requests served meanwhile is kept (RAM) - and
        // stays dirty: it is newer than what was just written
        bool newer = false;
        for (size_t i = 0; i < Api::MAX_KEYS; i++)
        {
            if (next.keys[i].used() && next.keys[i].uid == cfg_.keys[i].uid &&
                cfg_.keys[i].lastUsed > next.keys[i].lastUsed)
            {
                next.keys[i].lastUsed = cfg_.keys[i].lastUsed;
                newer = true;
            }
        }
        cfg_ = next;
        dirty_ = newer;
    }
    lastFlush_ = millis();
    return nullptr;
}
} // namespace

void begin(Logger &logger)
{
    log_ = &logger;
    if (!FileSystem::mounted())
    {
        log_->error("API keys: storage not mounted - no API keys (the API refuses every token)");
        loaded_ = true;
        return;
    }
    FlashWriteGuard guard; // the recovery below may rename / remove files
    if (!LittleFS.exists(FILE_PATH) && LittleFS.exists(TMP_PATH))
    {
        LittleFS.rename(TMP_PATH, FILE_PATH); // a reset between the remove and the rename
    }
    else if (LittleFS.exists(TMP_PATH))
    {
        LittleFS.remove(TMP_PATH);
    }
    File f = LittleFS.open(FILE_PATH, "r");
    if (!f)
    {
        log_->info("API keys: none yet (no /api.bin)");
        loaded_ = true;
        return;
    }
    uint8_t b[Api::CONFIG_BYTES + 1];
    const size_t size = f.size();
    const size_t n = size <= sizeof(b) ? f.read(b, sizeof(b)) : 0;
    f.close();
    Api::Config c;
    if (n == size && Api::decodeConfig(b, n, c))
    {
        std::lock_guard<std::mutex> l(mtx_);
        cfg_ = c;
        size_t keys = 0;
        for (const auto &k : c.keys)
        {
            keys += k.used();
        }
        log_->logf(LogLevel::INFO, "API keys: %u loaded", (unsigned)keys);
    }
    else
    {
        LittleFS.remove(CORRUPT_PATH);
        LittleFS.rename(FILE_PATH, CORRUPT_PATH);
        log_->error("API keys: /api.bin damaged - kept as /api.bin.corrupt, no keys, default cost settings");
    }
    loaded_ = true;
}

bool verify(const char *token, size_t len, Auth &out)
{
    out = Auth();
    std::lock_guard<std::mutex> l(mtx_);
    const int slot = Api::verifyToken(cfg_.keys, token, len);
    if (slot < 0)
    {
        return false;
    }
    const Api::Key &k = cfg_.keys[slot];
    out.slot = slot;
    out.uid = k.uid;
    out.scopes = k.scopes;
    out.hourLimit = k.hourLimit;
    out.dayLimit = k.dayLimit;
    return true;
}

bool current(int slot, uint32_t uid, Auth &out)
{
    out = Auth();
    if (slot < 0 || slot >= (int)Api::MAX_KEYS)
    {
        return false;
    }
    std::lock_guard<std::mutex> l(mtx_);
    const Api::Key &k = cfg_.keys[slot];
    if (!k.used() || k.uid != uid)
    {
        return false;
    }
    out.slot = slot;
    out.uid = k.uid;
    out.scopes = k.scopes;
    out.hourLimit = k.hourLimit;
    out.dayLimit = k.dayLimit;
    return true;
}

void touch(int slot)
{
    const uint32_t t = epochNow();
    if (slot < 0 || slot >= (int)Api::MAX_KEYS || !t)
    {
        return;
    }
    std::lock_guard<std::mutex> l(mtx_);
    if (cfg_.keys[slot].used() && cfg_.keys[slot].lastUsed != t)
    {
        cfg_.keys[slot].lastUsed = t;
        dirty_ = true;
    }
}

void cost(Api::CostSettings &out)
{
    std::lock_guard<std::mutex> l(mtx_);
    out = cfg_.cost;
}

Api::Config snapshot()
{
    std::lock_guard<std::mutex> l(mtx_);
    return cfg_;
}

void summary(unsigned &keys, uint32_t &globalHour, uint32_t &globalDay)
{
    std::lock_guard<std::mutex> l(mtx_);
    keys = 0;
    for (const auto &k : cfg_.keys)
    {
        keys += k.used();
    }
    globalHour = cfg_.cost.globalHour;
    globalDay = cfg_.cost.globalDay;
}

bool loaded()
{
    return loaded_;
}

const char *create(const char *name, uint8_t scopes, uint32_t hourLimit, uint32_t dayLimit,
                   char token[Api::TOKEN_LEN + 1], int &slot)
{
    slot = -1;
    token[0] = '\0';
    if (!Api::validName(name))
    {
        return "the name has 1 to 24 characters (no control characters)";
    }
    if (!scopes || (scopes & ~Api::SCOPE_ALL))
    {
        return "choose at least one scope";
    }
    uint8_t raw[Api::TOKEN_RANDOM];
    uint32_t uid = 0;
    if (!SecureRandom::fill(raw, sizeof(raw)) || !SecureRandom::u32(uid))
    {
        return "the secure random generator is not available";
    }
    char t[Api::TOKEN_LEN + 1];
    Api::tokenText(raw, t);
    memset(raw, 0, sizeof(raw));
    int chosen = -1;
    const char *e = change([&](Api::Config &c) -> const char * {
        for (size_t i = 0; i < Api::MAX_KEYS && chosen < 0; i++)
        {
            if (!c.keys[i].used())
            {
                chosen = (int)i;
            }
        }
        if (chosen < 0)
        {
            return "all 4 key slots are used - revoke a key first";
        }
        for (const auto &k : c.keys)
        {
            if (k.used() && k.uid == uid)
            {
                uid ^= 0x5A5A5A5A; // practically never: uids stay unique
            }
        }
        Api::Key &k = c.keys[chosen];
        k = Api::Key();
        k.uid = uid ? uid : 1;
        k.scopes = scopes;
        snprintf(k.name, sizeof(k.name), "%s", name);
        k.createdAt = epochNow();
        k.hourLimit = hourLimit;
        k.dayLimit = dayLimit;
        return Api::tokenHash(t, Api::TOKEN_LEN, k.hash) ? nullptr : "hashing failed";
    });
    if (e)
    {
        memset(t, 0, sizeof(t));
        return e;
    }
    memcpy(token, t, sizeof(t));
    memset(t, 0, sizeof(t));
    slot = chosen;
    resetDue_ |= (uint8_t)(1u << chosen); // the slot's counters start at 0 for the new key
    char s[24];
    Api::scopeText(scopes, s, sizeof(s));
    log_->logf(LogLevel::WARNING, "API key %d created (%s)", chosen, s); // never the token
    return nullptr;
}

const char *revoke(int slot, uint32_t uid)
{
    const char *e = change([&](Api::Config &c) -> const char * {
        if (slot < 0 || slot >= (int)Api::MAX_KEYS || !c.keys[slot].used() || c.keys[slot].uid != uid)
        {
            return "no such key (revoked already?)";
        }
        c.keys[slot] = Api::Key();
        return nullptr;
    });
    if (!e)
    {
        log_->logf(LogLevel::WARNING, "API key %d revoked", slot);
        resetDue_ |= (uint8_t)(1u << slot);
    }
    return e;
}

const char *setLimits(int slot, uint32_t uid, uint32_t hourLimit, uint32_t dayLimit)
{
    return change([&](Api::Config &c) -> const char * {
        if (slot < 0 || slot >= (int)Api::MAX_KEYS || !c.keys[slot].used() || c.keys[slot].uid != uid)
        {
            return "no such key";
        }
        c.keys[slot].hourLimit = hourLimit;
        c.keys[slot].dayLimit = dayLimit;
        return nullptr;
    });
}

const char *setCost(const Api::CostSettings &cs)
{
    const char *e = change([&](Api::Config &c) -> const char * {
        c.cost = cs;
        return nullptr;
    });
    if (!e)
    {
        log_->info("API cost protection settings saved");
    }
    return e;
}

void process()
{
    for (int i = 0; i < (int)Api::MAX_KEYS && resetDue_; i++)
    {
        if (!(resetDue_ & (1u << i)))
        {
            continue;
        }
        // A StoreTask job; cleared only once it succeeded (the counters
        // reset AND checkpointed); a busy pool or a failed
        // checkpoint is tried again after RESET_RETRY_MS
        std::shared_ptr<StoreTask::Job> &j = resetJob_[i];
        if (j && j->done.load())
        {
            if (j->code == 200)
            {
                resetDue_ &= (uint8_t) ~(1u << i);
            }
            else
            {
                resetRetryAt_[i] = millis() + RESET_RETRY_MS;
            }
            j.reset();
            continue;
        }
        if (!j && (int32_t)(millis() - resetRetryAt_[i]) >= 0)
        {
            j = StoreTask::resetKeyCost((uint8_t)i);
            if (!j)
            {
                resetRetryAt_[i] = millis() + 1000; // the job pool is busy
            }
        }
    }
    bool dirty;
    {
        std::lock_guard<std::mutex> l(mtx_);
        dirty = dirty_;
    }
    if (!dirty || millis() - lastFlush_ < FLUSH_EVERY_MS)
    {
        return;
    }
    lastFlush_ = millis(); // also after a failure: the next try in an hour
    if (const char *e = change([](Api::Config &) -> const char * { return nullptr; }))
    {
        log_->logf(LogLevel::WARNING, "API keys: last_used not saved (%s)", e);
    }
}
} // namespace ApiKeys
