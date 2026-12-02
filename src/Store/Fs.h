/**
 * SMS Gateway Pro
 *
 * Store::Fs - the file operations the message store needs (design 4).
 * The device implementation is Store/PosixFs.cpp (LittleFS through the
 * ESP-IDF VFS); the native tests use an in-memory file system with crash
 * injection (test/store_support/MemFs.h).
 *
 * Every mutating call is one complete, durable operation: the file is
 * closed (LittleFS commits at close / sync; a power loss before that keeps
 * the old content) before it returns. A crash between two calls leaves the
 * state after the first one - the store's write orders and the boot
 * reconciliation (Store/MessageStore.h) are built on exactly that. On the
 * device each mutating call takes the flash write permit
 * (Hardware/FlashPermit.h), so callers keep each call short: at most one
 * record, or one chunk of at most CHUNK bytes.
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

namespace Store
{
class Fs
{
public:
    // The largest write of one call (bytes): ~1 LittleFS block, < 150 ms
    // with the permit (M1: 4 kB steps took 57 ms on average, 121 ms max)
    static constexpr size_t CHUNK = 4096;
    static constexpr size_t NAME_LEN = 32; // file names in a directory listing

    using ListFn = void (*)(void *ctx, const char *name, long size);

    virtual ~Fs() = default;

    static constexpr long MISSING = -1;
    static constexpr long IO_ERROR = -2;

    // Size in bytes; MISSING = no such file, IO_ERROR = it could not be told
    virtual long size(const char *path) = 0;
    // Reads up to n bytes at off; got = bytes read (fewer only at the end
    // of the file). false = I/O error / no file
    virtual bool read(const char *path, uint32_t off, void *buf, size_t n, size_t &got) = 0;

    // Read handle for scanning a file (one open, many reads). -1 = failed
    virtual int openRead(const char *path) = 0;
    virtual bool pread(int h, uint32_t off, void *buf, size_t n, size_t &got) = 0;
    virtual void closeRead(int h) = 0;

    // Creates (or replaces) path with data (n <= CHUNK)
    virtual bool create(const char *path, const void *data, size_t n) = 0;
    // Appends (creates when missing; n <= CHUNK)
    virtual bool append(const char *path, const void *data, size_t n) = 0;
    // Writes in place at off (must be <= the size; n <= CHUNK)
    virtual bool writeAt(const char *path, uint32_t off, const void *data, size_t n) = 0;
    virtual bool truncate(const char *path, uint32_t size) = 0;
    // Atomic, replaces to
    virtual bool rename(const char *from, const char *to) = 0;
    // true also when it did not exist
    virtual bool remove(const char *path) = 0;
    virtual bool mkdir(const char *path) = 0;
    // Calls fn for every regular file of dir (name without the directory);
    // false = the directory could not be read completely
    virtual bool list(const char *dir, ListFn fn, void *ctx) = 0;
    // Occupied / total bytes of the partition (blocks x block size)
    virtual bool usage(uint64_t &used, uint64_t &total) = 0;
};
} // namespace Store
