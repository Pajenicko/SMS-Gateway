/**
 * In-memory Store::Fs for the native tests, with crash and error
 * injection.
 *
 * Every mutating call is atomic, as LittleFS commits a file at close:
 * either it happened or not. A crash is injected before the n-th mutating
 * call (crashAt): that call does not happen and MemFs::Crash is thrown;
 * the test then drops the MessageStore (its RAM) and opens a new one on
 * the same files - a power cut between two calls. failReadAt makes the
 * n-th reading call fail (size: IO_ERROR). tornAppend additionally
 * lets the crashing call be an append that wrote only a prefix (a torn
 * tail, which LittleFS itself would not produce: the store must cope
 * anyway). emptyCreate lets a crashing create / append of a file that did
 * not exist leave it empty: LittleFS commits the new directory entry at
 * open and the data only at close (M7: seen on the board after a reset
 * during a reasm/ write). failAt makes the n-th mutating call fail (an
 * I/O error).
 */

#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "../../src/Store/Fs.h"

class MemFs : public Store::Fs
{
public:
    struct Crash
    {
        const char *where;
    };

    std::map<std::string, std::vector<uint8_t>> files;
    std::set<std::string> dirs;
    long ops = 0;        // mutating calls so far
    long crashAt = -1;   // crash before this mutating call (1-based count), -1 = never
    long failAt = -1;    // fail this mutating call
    std::string failOnPath;  // the failOnNth-th mutating call on a path containing this fails
    int failOnNth = 0;
    long reads = 0;      // reading calls so far (size, read, openRead, pread, list)
    long failReadAt = -1; // fail this reading call (an I/O error)
    std::string failReadPath; // every read of a path containing this fails (a bad block)
    bool failAllWrites = false;
    bool tornAppend = false;
    bool emptyCreate = false;
    size_t maxBytes = 8u * 1024 * 1024;

    long size(const char *path) override
    {
        if (readFault())
        {
            return IO_ERROR;
        }
        auto it = files.find(path);
        return it == files.end() ? MISSING : (long)it->second.size();
    }

    bool read(const char *path, uint32_t off, void *buf, size_t n, size_t &got) override
    {
        got = 0;
        if (readFault() || badPath(path))
        {
            return false;
        }
        return readRaw(path, off, buf, n, got);
    }
    bool badPath(const char *path) const
    {
        return !failReadPath.empty() && std::string(path).find(failReadPath) != std::string::npos;
    }

    bool readRaw(const char *path, uint32_t off, void *buf, size_t n, size_t &got)
    {
        got = 0;
        auto it = files.find(path);
        if (it == files.end())
        {
            return false;
        }
        if (off >= it->second.size())
        {
            return true;
        }
        got = std::min(n, it->second.size() - off);
        memcpy(buf, it->second.data() + off, got);
        return true;
    }

    int openRead(const char *path) override
    {
        if (readFault() || badPath(path) || !files.count(path))
        {
            return -1;
        }
        handles[++lastHandle] = path;
        return lastHandle;
    }
    bool pread(int h, uint32_t off, void *buf, size_t n, size_t &got) override
    {
        got = 0;
        auto it = handles.find(h);
        if (readFault() || it == handles.end())
        {
            return false;
        }
        return readRaw(it->second.c_str(), off, buf, n, got);
    }
    void closeRead(int h) override { handles.erase(h); }

    bool create(const char *path, const void *data, size_t n) override
    {
        emptyIfNew(path);
        if (!step("create", path) || n > CHUNK)
        {
            return false;
        }
        files[path].assign((const uint8_t *)data, (const uint8_t *)data + n);
        return true;
    }

    bool append(const char *path, const void *data, size_t n) override
    {
        if (n > CHUNK)
        {
            return false;
        }
        emptyIfNew(path);
        ops++;
        if (ops == crashAt)
        {
            if (tornAppend && n > 1)
            {
                auto &f = files[path];
                f.insert(f.end(), (const uint8_t *)data, (const uint8_t *)data + n / 2);
            }
            throw Crash{"append"};
        }
        if (ops == failAt || failAllWrites || used() + n > maxBytes || pathFault(path))
        {
            return false;
        }
        auto &f = files[path];
        f.insert(f.end(), (const uint8_t *)data, (const uint8_t *)data + n);
        return true;
    }

    bool writeAt(const char *path, uint32_t off, const void *data, size_t n) override
    {
        if (!step("writeAt", path))
        {
            return false;
        }
        auto it = files.find(path);
        if (it == files.end() || off > it->second.size())
        {
            return false;
        }
        if (off + n > it->second.size())
        {
            it->second.resize(off + n);
        }
        memcpy(it->second.data() + off, data, n);
        return true;
    }

    bool truncate(const char *path, uint32_t size) override
    {
        auto it = files.find(path);
        if (it == files.end())
        {
            return false;
        }
        if (!step("truncate", path))
        {
            return false;
        }
        it->second.resize(std::min<size_t>(size, it->second.size()));
        return true;
    }

    bool rename(const char *from, const char *to) override
    {
        if (!step("rename", from))
        {
            return false;
        }
        auto it = files.find(from);
        if (it == files.end())
        {
            return false;
        }
        files[to] = it->second;
        files.erase(from);
        return true;
    }

    bool remove(const char *path) override
    {
        if (!files.count(path))
        {
            return true;
        }
        if (!step("remove", path))
        {
            return false;
        }
        files.erase(path);
        return true;
    }

    bool mkdir(const char *path) override
    {
        dirs.insert(path);
        return true;
    }

    bool list(const char *dir, ListFn fn, void *ctx) override
    {
        if (readFault())
        {
            return false;
        }
        const std::string prefix = std::string(dir) + "/";
        std::vector<std::pair<std::string, long>> names;
        for (auto &f : files)
        {
            if (f.first.compare(0, prefix.size(), prefix) == 0 && f.first.find('/', prefix.size()) == std::string::npos)
            {
                names.push_back({f.first.substr(prefix.size()), (long)f.second.size()});
            }
        }
        for (auto &n : names)
        {
            fn(ctx, n.first.c_str(), n.second);
        }
        return true;
    }

    bool usage(uint64_t &u, uint64_t &total) override
    {
        u = used();
        total = maxBytes;
        return true;
    }

    size_t used() const
    {
        size_t u = 0;
        for (auto &f : files)
        {
            u += (f.second.size() + 4095) / 4096 * 4096;
        }
        return u;
    }

    size_t count(const std::string &prefix) const
    {
        size_t n = 0;
        for (auto &f : files)
        {
            n += f.first.compare(0, prefix.size(), prefix) == 0;
        }
        return n;
    }

private:
    bool readFault()
    {
        reads++;
        return reads == failReadAt;
    }
    bool pathFault(const char *path)
    {
        if (failOnNth > 0 && !failOnPath.empty() && std::string(path).find(failOnPath) != std::string::npos &&
            --failOnNth == 0)
        {
            return true;
        }
        return false;
    }
    // Before a create / append: when this call is the one that crashes and
    // the file is new, it is left behind empty (emptyCreate)
    void emptyIfNew(const char *path)
    {
        if (emptyCreate && ops + 1 == crashAt && files.find(path) == files.end())
        {
            files[path];
        }
    }
    bool step(const char *what, const char *path)
    {
        ops++;
        if (ops == crashAt)
        {
            throw Crash{what};
        }
        return !(ops == failAt || failAllWrites || pathFault(path));
    }
    std::map<int, std::string> handles;
    int lastHandle = 0;
};
