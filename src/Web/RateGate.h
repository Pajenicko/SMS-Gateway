/**
 * SMS Gateway Pro
 *
 * RateGate - a token bucket for new TCP connections of the web server,
 * global and per client address (a flood of requests
 * from the LAN). Checked in the lwIP thread when a connection is accepted
 * (scripts/patch_asyncwebserver.py): a connection over the rate is reset
 * before any request reaches the web server's task, so a flood costs the
 * gateway an accept and a reset, not a request.
 *
 * - Global: RATE per second, BURST at once. Far above what the admin pages
 *   and an integration need (a page load opens 1-3 connections; the API
 *   answers one SMS part a second), far below what starved the loop task
 *   on the bench (~80 requests/s of cheap answers).
 * - Per address: PER_IP_RATE / PER_IP_BURST for each of the last PER_IP_SLOTS
 *   addresses seen (the least recently used slot is reused): one flooding
 *   host cannot take the whole global budget. All clients behind one proxy
 *   share an address - they share its budget too (documented).
 *
 * Pure C++ (one writer: the lwIP thread; the counters are atomics for the
 * diagnostics), unit-tested natively (test/test_web_forms).
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>

class RateGate
{
public:
    static constexpr uint32_t RATE = 40;        // new connections per second, all clients
    static constexpr uint32_t BURST = 80;
    static constexpr uint32_t PER_IP_RATE = 30; // ... of one address
    static constexpr uint32_t PER_IP_BURST = 60;
    static constexpr size_t PER_IP_SLOTS = 8;

    // A new connection from ip (IPv4, network order - any 32-bit key) at
    // nowMs: true = accept it (takes a token of both buckets)
    bool allow(uint32_t ip, uint32_t nowMs)
    {
        if (!enabled)
        {
            return true;
        }
        Bucket &g = global_;
        refill(g, nowMs, RATE, BURST);
        Slot *s = slot(ip, nowMs);
        refill(s->b, nowMs, PER_IP_RATE, PER_IP_BURST);
        s->used = nowMs;
        if (g.milli < 1000)
        {
            refusedGlobal++;
            return false;
        }
        if (s->b.milli < 1000)
        {
            refusedIp++;
            return false;
        }
        g.milli -= 1000;
        s->b.milli -= 1000;
        return true;
    }

    // Bench builds only switch it off (POST /diag/bench/gate): the flood
    // tests of the async task's yield without the gate in front
    std::atomic<bool> enabled{true};
    std::atomic<uint32_t> refusedGlobal{0};
    std::atomic<uint32_t> refusedIp{0};

private:
    struct Bucket
    {
        uint32_t milli = 0; // tokens x 1000
        uint32_t at = 0;    // ms of the last refill
        bool init = false;
    };
    struct Slot
    {
        uint32_t ip = 0;
        uint32_t used = 0;
        bool taken = false;
        Bucket b;
    };

    static void refill(Bucket &b, uint32_t now, uint32_t rate, uint32_t burst)
    {
        if (!b.init)
        {
            b.init = true;
            b.at = now;
            b.milli = burst * 1000;
            return;
        }
        const uint32_t dt = now - b.at; // wraps correctly
        if (dt == 0)
        {
            return;
        }
        b.at = now;
        const uint64_t add = (uint64_t)dt * rate; // ms x per-second rate = milli-tokens
        const uint64_t v = (uint64_t)b.milli + add;
        b.milli = v > (uint64_t)burst * 1000 ? burst * 1000 : (uint32_t)v;
    }

    Slot *slot(uint32_t ip, uint32_t now)
    {
        for (Slot &s : slots_)
        {
            if (s.taken && s.ip == ip)
            {
                return &s;
            }
        }
        Slot *lru = &slots_[0];
        for (Slot &s : slots_)
        {
            if (!s.taken)
            {
                lru = &s;
                break;
            }
            if ((int32_t)(s.used - lru->used) < 0)
            {
                lru = &s;
            }
        }
        // A new address in a free or the least recently used slot (a full
        // bucket: an address unseen lately has its burst)
        *lru = Slot();
        lru->taken = true;
        lru->ip = ip;
        lru->used = now;
        return lru;
    }

    Bucket global_;
    Slot slots_[PER_IP_SLOTS];
};
