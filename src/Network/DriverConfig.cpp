/**
 * SMS Gateway Pro
 *
 * Smaller network driver buffers (linker wraps)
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

// The Arduino core builds the driver configurations itself (WiFiGeneric.cpp) and the prebuilt IDF libraries take their defaults from the
// framework's sdkconfig. The linker redirects calls of the wrapped functions here
// (-Wl,--wrap=..., platformio.ini); only values that cost RAM are lowered,
// everything else is passed on unchanged. scripts/check_wraps.py fails the
// build when a wrap is configured but not linked.

#include <Arduino.h>
#include <esp_partition.h>
#include <esp_wifi.h>
#include "../config.h"

// WiFi: static RX buffers (1.6 kB each, allocated at init) 4 -> 2, dynamic
// RX / TX buffers (allocated per frame) capped at 16 instead of 32, RX
// management buffers 5 -> 3, no ESP-NOW peers (unused), no CSI (unused).
// The block-ack RX window is kept at most the static RX buffers (as the IDF
// recommends; the hardware receives a whole aggregate into them): with 2
// buffers and the default window (Lite 16, Pro 6) uploads to the Lite ran
// ~15 % slower, with a window of 2 as fast as with the stock buffers.
static constexpr int WIFI_STATIC_RX = 2;
static constexpr int WIFI_DYNAMIC_RX = 16;
static constexpr int WIFI_DYNAMIC_TX = 16;
static constexpr int WIFI_RX_MGMT = 3;

extern "C" esp_err_t __real_esp_wifi_init(const wifi_init_config_t *config);

extern "C" esp_err_t __wrap_esp_wifi_init(const wifi_init_config_t *config)
{
    if (config == nullptr)
    {
        return __real_esp_wifi_init(config);
    }
    wifi_init_config_t cfg = *config;
    cfg.static_rx_buf_num = min(cfg.static_rx_buf_num, WIFI_STATIC_RX);
    cfg.dynamic_rx_buf_num = min(cfg.dynamic_rx_buf_num, WIFI_DYNAMIC_RX);
    cfg.dynamic_tx_buf_num = min(cfg.dynamic_tx_buf_num, WIFI_DYNAMIC_TX);
    cfg.rx_mgmt_buf_num = min(cfg.rx_mgmt_buf_num, WIFI_RX_MGMT);
    cfg.rx_ba_win = min(cfg.rx_ba_win, cfg.static_rx_buf_num);
    cfg.espnow_max_encrypt_num = 0;
    cfg.csi_enable = 0;
    return __real_esp_wifi_init(&cfg);
}

// No esp_modem wrap: this firmware talks plain AT over UART2 and never
// links PPP / esp_modem (design section 2)

// --- LittleFS metadata compaction bound (design 5.7, M5 hardening) ---------------------------
//
// M3 measured file operations of up to ~0.9 s under the flash permit at
// full quota and suspected the block allocator's lookahead window (128 B
// = 1,024 blocks, half of our 2,016-block partition). Measured on
// the board (3,000 appends at full quota each): a lookahead over
// the whole partition (256 B) changed nothing (operations >= 300 ms 260 vs
// 261, average 74 ms both) - the slow operations are the compactions of
// the directories' metadata pairs: with the default metadata_max (= the
// 4 kB block) a full metadata log is rewritten about every 11th append of
// a received record (~26 of 300 appends >= 300 ms). metadata_max = 1 kB
// bounds what a compaction moves (littlefs's knob for exactly this);
// measured together with the lookahead over the whole partition (both are
// set): operations >= 300 ms 4 of 3,000 instead of 260, the average 74 ->
// 62 ms.
//
// The prebuilt component (joltwallet/littlefs in the framework libraries)
// takes its configuration from Kconfig and has no option for metadata_max;
// rebuilding the framework libraries (pioarduino's custom_sdkconfig, a full
// ESP-IDF build) would not be reproducible from this repository - instead
// lfs_mount() is wrapped (-Wl,--wrap=lfs_mount, platformio.ini) and the
// field is set before the real mount. metadata_max is not part of the
// on-disk format: an existing file system mounts as before, its larger
// metadata logs are compacted to the bound at their next compaction.
//
// struct lfs_config is mirrored from littlefs 2.11 (the component has
// neither LFS_THREADSAFE nor LFS_MULTIVERSION); the change is applied only
// when every field around it holds exactly the prebuilt configuration's
// values (read / prog 128, block 4096, cache 512, lookahead 128, no caller
// buffers, metadata_max 0; the block count 0 = from the superblock, then
// the partition's size), so a different layout or configuration (a
// framework update) leaves the mount untouched - logged at boot.

namespace
{
struct LfsConfigMirror
{
    void *context;
    void *read, *prog, *erase, *sync;
    uint32_t read_size, prog_size, block_size, block_count;
    int32_t block_cycles;
    uint32_t cache_size, lookahead_size, compact_thresh;
    void *read_buffer, *prog_buffer, *lookahead_buffer;
    uint32_t name_max, file_max, attr_max, metadata_max, inline_max;
};
constexpr uint32_t LFS_METADATA_MAX = 1024; // a factor of the 4 kB block, a multiple of read / prog 128
} // namespace

// The metadata bound set at mount (0 = not applied: the configuration did not match)
extern "C"
{
    uint32_t lfsMetadataMax = 0;
    uint32_t lfsLookahead = 0;
}

extern "C" int __real_lfs_mount(void *lfs, const void *config);

extern "C" int __wrap_lfs_mount(void *lfs, const void *config)
{
#if !defined(SMSGW_LFS_STOCK)
    // const in the API, but it is the component's own (writable) copy in its partition state
    LfsConfigMirror *c = (LfsConfigMirror *)config;
    // block_count is 0 in this component version (LittleFS takes it from
    // the superblock): the "spiffs" partition's size gives it
    const esp_partition_t *part = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, "spiffs");
    const uint32_t blocks = c && c->block_count ? c->block_count : part ? part->size / 4096 : 0;
    if (c && c->read_size == 128 && c->prog_size == 128 && c->block_size == 4096 && c->cache_size == 512 &&
        c->lookahead_size == 128 && c->read_buffer == nullptr && c->prog_buffer == nullptr &&
        c->lookahead_buffer == nullptr && c->metadata_max == 0 && blocks >= 1024 && blocks <= 8192)
    {
        c->metadata_max = LFS_METADATA_MAX;
        // The allocator window over the whole partition (2,016 blocks: 256 B,
        // +128 B of heap; LittleFS caps the window at the block count): the
        // smaller metadata pairs split / merge more often and each split
        // allocates blocks - one walk then serves every free block
        c->lookahead_size = ((blocks + 7) / 8 + 7) & ~7u;
        lfsMetadataMax = c->metadata_max;
        lfsLookahead = c->lookahead_size;
    }
#endif
    return __real_lfs_mount(lfs, config);
}
