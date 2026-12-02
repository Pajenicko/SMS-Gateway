/**
 * SMS Gateway Pro
 *
 * PosixFs - see PosixFs.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "PosixFs.h"

#include <Arduino.h>
#include <dirent.h>
#include <errno.h>
#include <esp_littlefs.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../Hardware/FlashPermit.h"

namespace Store
{
namespace
{
constexpr const char *BASE = "/littlefs";

struct FullPath
{
    char p[80];
    explicit FullPath(const char *path) { snprintf(p, sizeof(p), "%s%s", BASE, path); }
};

bool writeAll(int fd, const void *data, size_t n)
{
    const uint8_t *b = (const uint8_t *)data;
    while (n)
    {
        const ssize_t w = ::write(fd, b, n);
        if (w <= 0)
        {
            return false;
        }
        b += w;
        n -= (size_t)w;
    }
    return true;
}
} // namespace

void PosixFs::timed(uint32_t startMs)
{
    const uint32_t d = millis() - startMs;
    longest_ = d > longest_ ? d : longest_;
    longestEver_ = d > longestEver_ ? d : longestEver_;
}

uint32_t PosixFs::takeLongestWriteMs()
{
    const uint32_t v = longest_;
    longest_ = 0;
    return v;
}

long PosixFs::size(const char *path)
{
    FullPath f(path);
    struct stat st;
    if (::stat(f.p, &st) != 0)
    {
        return errno == ENOENT ? MISSING : IO_ERROR;
    }
    return (long)st.st_size;
}

bool PosixFs::read(const char *path, uint32_t off, void *buf, size_t n, size_t &got)
{
    got = 0;
    const int h = openRead(path);
    if (h < 0)
    {
        return false;
    }
    const bool ok = pread(h, off, buf, n, got);
    closeRead(h);
    return ok;
}

int PosixFs::openRead(const char *path)
{
    FullPath f(path);
    return ::open(f.p, O_RDONLY);
}

bool PosixFs::pread(int h, uint32_t off, void *buf, size_t n, size_t &got)
{
    got = 0;
    if (::lseek(h, (off_t)off, SEEK_SET) != (off_t)off)
    {
        return false;
    }
    uint8_t *b = (uint8_t *)buf;
    while (got < n)
    {
        const ssize_t r = ::read(h, b + got, n - got);
        if (r < 0)
        {
            return false;
        }
        if (r == 0)
        {
            break;
        }
        got += (size_t)r;
    }
    return true;
}

void PosixFs::closeRead(int h)
{
    if (h >= 0)
    {
        ::close(h);
    }
}

bool PosixFs::create(const char *path, const void *data, size_t n)
{
    FullPath f(path);
    FlashWriteGuard g;
    const uint32_t t0 = millis();
    const int fd = ::open(f.p, O_WRONLY | O_CREAT | O_TRUNC, 0664);
    if (fd < 0)
    {
        return false;
    }
    bool ok = writeAll(fd, data, n);
    ok = ::fsync(fd) == 0 && ok;
    ok = ::close(fd) == 0 && ok;
    timed(t0);
    return ok;
}

bool PosixFs::append(const char *path, const void *data, size_t n)
{
    FullPath f(path);
    FlashWriteGuard g;
    const uint32_t t0 = millis();
    const int fd = ::open(f.p, O_WRONLY | O_CREAT | O_APPEND, 0664);
    if (fd < 0)
    {
        return false;
    }
    bool ok = writeAll(fd, data, n);
    ok = ::fsync(fd) == 0 && ok;
    ok = ::close(fd) == 0 && ok;
    timed(t0);
    return ok;
}

bool PosixFs::writeAt(const char *path, uint32_t off, const void *data, size_t n)
{
    FullPath f(path);
    FlashWriteGuard g;
    const uint32_t t0 = millis();
    const int fd = ::open(f.p, O_RDWR);
    if (fd < 0)
    {
        return false;
    }
    bool ok = ::lseek(fd, (off_t)off, SEEK_SET) == (off_t)off && writeAll(fd, data, n);
    ok = ::fsync(fd) == 0 && ok;
    ok = ::close(fd) == 0 && ok;
    timed(t0);
    return ok;
}

bool PosixFs::truncate(const char *path, uint32_t size)
{
    FullPath f(path);
    FlashWriteGuard g;
    const uint32_t t0 = millis();
    const bool ok = ::truncate(f.p, (off_t)size) == 0;
    timed(t0);
    return ok;
}

bool PosixFs::rename(const char *from, const char *to)
{
    FullPath a(from), b(to);
    FlashWriteGuard g;
    const uint32_t t0 = millis();
    const bool ok = ::rename(a.p, b.p) == 0;
    timed(t0);
    return ok;
}

bool PosixFs::remove(const char *path)
{
    FullPath f(path);
    struct stat st;
    if (::stat(f.p, &st) != 0)
    {
        return errno == ENOENT;
    }
    FlashWriteGuard g;
    const uint32_t t0 = millis();
    const bool ok = ::unlink(f.p) == 0 || errno == ENOENT;
    timed(t0);
    return ok;
}

bool PosixFs::mkdir(const char *path)
{
    FullPath f(path);
    struct stat st;
    if (::stat(f.p, &st) == 0)
    {
        return S_ISDIR(st.st_mode);
    }
    FlashWriteGuard g;
    return ::mkdir(f.p, 0775) == 0 || errno == EEXIST;
}

bool PosixFs::list(const char *dir, ListFn fn, void *ctx)
{
    FullPath f(dir);
    DIR *d = ::opendir(f.p);
    if (!d)
    {
        return false;
    }
    // readdir() returns nullptr at the end and on an error; only errno
    // tells them apart (an error must not look like a short directory: the
    // reconciliation would take the missing files for gone)
    bool ok = true;
    for (;;)
    {
        errno = 0;
        struct dirent *e = ::readdir(d);
        if (!e)
        {
            ok = errno == 0;
            break;
        }
        if (e->d_type == DT_DIR || e->d_name[0] == '.')
        {
            continue;
        }
        fn(ctx, e->d_name, -1);
    }
    ::closedir(d);
    return ok;
}

bool PosixFs::usage(uint64_t &used, uint64_t &total)
{
    size_t t = 0, u = 0;
    if (esp_littlefs_info("spiffs", &t, &u) != ESP_OK)
    {
        return false;
    }
    used = u;
    total = t;
    return true;
}
} // namespace Store
