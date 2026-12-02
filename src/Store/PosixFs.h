/**
 * SMS Gateway Pro
 *
 * PosixFs - Store::Fs on the LittleFS partition through the ESP-IDF VFS
 * (mounted by Storage/FileSystem at /littlefs). Every mutating call opens,
 * writes and closes the file (LittleFS commits at close, so each call is
 * atomic: a power loss keeps the old content) and holds the flash write
 * permit for exactly that call (Hardware/FlashPermit.h: the modem task
 * never meets a long write while it reads a long answer). Reads take no
 * permit. Used by the StoreTask only.
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include "Fs.h"

namespace Store
{
class PosixFs : public Fs
{
public:
    long size(const char *path) override;
    bool read(const char *path, uint32_t off, void *buf, size_t n, size_t &got) override;
    int openRead(const char *path) override;
    bool pread(int h, uint32_t off, void *buf, size_t n, size_t &got) override;
    void closeRead(int h) override;
    bool create(const char *path, const void *data, size_t n) override;
    bool append(const char *path, const void *data, size_t n) override;
    bool writeAt(const char *path, uint32_t off, const void *data, size_t n) override;
    bool truncate(const char *path, uint32_t size) override;
    bool rename(const char *from, const char *to) override;
    bool remove(const char *path) override;
    bool mkdir(const char *path) override;
    bool list(const char *dir, ListFn fn, void *ctx) override;
    bool usage(uint64_t &used, uint64_t &total) override;

    // Longest mutating call (ms) since the last read of it, and in all
    uint32_t takeLongestWriteMs();
    uint32_t longestWriteMs() const { return longestEver_; }

private:
    void timed(uint32_t startMs);
    uint32_t longest_ = 0, longestEver_ = 0;
};
} // namespace Store
