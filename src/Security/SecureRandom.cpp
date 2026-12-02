/**
 * SMS Gateway Pro
 *
 * SecureRandom - see SecureRandom.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "SecureRandom.h"

#include <bootloader_random.h>
#include <esp_mac.h>
#include <esp_random.h>
#include <esp_wifi.h>
#include <mutex>

#include "Drbg.h"

namespace SecureRandom
{
namespace
{
std::mutex mtx;
Drbg drbg; // under mtx

bool wifiDriverLoaded()
{
    wifi_mode_t mode;
    return esp_wifi_get_mode(&mode) == ESP_OK;
}
} // namespace

bool begin()
{
    std::lock_guard<std::mutex> lock(mtx);
    if (drbg.seeded())
    {
        return true;
    }
    if (wifiDriverLoaded())
    {
        return false; // the bootloader entropy source must not run next to WiFi
    }
    uint8_t entropy[128];
    bootloader_random_enable();
    esp_fill_random(entropy, sizeof(entropy));
    bootloader_random_disable();
    uint8_t pers[16] = {'s', 'm', 's', 'g', 'w', '-', 'd', 'r', 'b', 'g'};
    esp_efuse_mac_get_default(pers + 10); // 6 bytes
    const bool ok = drbg.seed(entropy, sizeof(entropy), pers, sizeof(pers));
    memset(entropy, 0, sizeof(entropy));
    return ok;
}

bool seeded()
{
    std::lock_guard<std::mutex> lock(mtx);
    return drbg.seeded();
}

bool fill(uint8_t *out, size_t len)
{
    std::lock_guard<std::mutex> lock(mtx);
    return drbg.fill(out, len);
}

bool u32(uint32_t &out)
{
    uint8_t b[4];
    if (!fill(b, sizeof(b)))
    {
        return false;
    }
    out = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
    return true;
}

void mixHardware()
{
    if (!wifiDriverLoaded())
    {
        return; // esp_random() is not a true RNG without the radio
    }
    uint8_t fresh[32];
    esp_fill_random(fresh, sizeof(fresh));
    {
        std::lock_guard<std::mutex> lock(mtx);
        drbg.mix(fresh, sizeof(fresh));
    }
    memset(fresh, 0, sizeof(fresh));
}
} // namespace SecureRandom
