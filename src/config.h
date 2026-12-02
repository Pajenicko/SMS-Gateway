/**
 * SMS Gateway Pro
 *
 * Firmware-wide settings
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

#include "version.h"
#include "board_config.h"

// LOG_RING_BYTES, LOG_MESSAGE_CAPACITY and WEB_HEAVY_RESPONSES_MAX are
// set per board (board_config.h)

#define WDT_TIMEOUT 10 // task watchdog timeout (s)

// LittleFS
#define CONFIG_FILE "/config.json" // settings (Storage/ConfigManager.h)

// Access point for the first setup (Network/Uplink.h): open, this prefix +
// the last 3 bytes of the station MAC
#define AP_NAME_PREFIX "SMS-GW-"

// NTP: up to three servers; a server announced by DHCP takes the first slot.
// SNTP re-syncs every 3 h (CONFIG_LWIP_SNTP_UPDATE_DELAY); between syncs and
// when a sync fails the clock keeps running
#define NTP_SERVER_1 "pool.ntp.org"
#define NTP_SERVER_2 "time.cloudflare.com"
#define NTP_SERVER_3 "time.google.com"
#define TIME_STALE_AFTER_S (24 * 3600) // no successful sync for this long = stale

#define HTTP_PORT 80

// Access point address: an unusual /24 that does not clash with common LANs
// (the REST API refuses any client of this subnet, Web/WebServer.cpp)
#define AP_IP_A 10
#define AP_IP_B 217
#define AP_IP_C 88
#define AP_IP_D 1
