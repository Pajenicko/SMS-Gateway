/**
 * SMS Gateway Pro
 *
 * SecureRandom - the source of every secret (session tokens, password
 * salts, the recovery access point passphrase; later API tokens and the
 * webhook secret).
 *
 * esp_random() is a true RNG only while the WiFi / BT radio runs or the
 * bootloader entropy source (SAR ADC noise through I2S0) is on; this
 * gateway normally runs on Ethernet with WiFi off. So, first thing in
 * setup() and before any WiFi start: bootloader_random_enable(), 128 bytes
 * of esp_fill_random() (>= 256 bits of entropy), bootloader_random_disable()
 * - never while the WiFi driver runs (it shares the SAR ADC) - and these
 * seed an mbedtls CTR-DRBG (Security/Drbg.h) with the chip's MAC as the
 * personalization string. While the WiFi radio runs, Uplink mixes
 * esp_random() output in now and then. All calls are thread-safe (mutex).
 * Without a seed every call fails: secrets are never made from a weak
 * source.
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

namespace SecureRandom
{
// setup(), before any WiFi start (the bootloader entropy source and the
// WiFi driver share the SAR ADC). false = not seeded
bool begin();
bool seeded();

// false: not seeded or the generator failed (out must not be used)
bool fill(uint8_t *out, size_t len);
bool u32(uint32_t &out);

// While the WiFi radio runs: mix 32 bytes of esp_random() into the state
void mixHardware();
} // namespace SecureRandom
