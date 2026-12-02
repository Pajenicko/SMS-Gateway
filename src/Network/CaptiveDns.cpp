/**
 * SMS Gateway Pro
 *
 * CaptiveDns - see CaptiveDns.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "CaptiveDns.h"

#include <atomic>
#include <lwip/def.h>
#include <lwip/pbuf.h>
#include <lwip/priv/tcpip_priv.h>
#include <lwip/udp.h>

#include "CaptiveDnsReply.h"

namespace CaptiveDns
{
namespace
{
constexpr size_t MAX_QUERY = 512;

// Written in the lwIP thread (start / stop run there), read by running()
std::atomic<udp_pcb *> pcb{nullptr};
std::atomic<uint32_t> apIp{0};
std::atomic<uint32_t> answeredCount{0};
std::atomic<uint32_t> ignoredCount{0};

// lwIP thread
void onQuery(void *, udp_pcb *upcb, pbuf *p, const ip_addr_t *addr, u16_t port)
{
    if (!p)
    {
        return;
    }
    const uint32_t ap = apIp.load();
    const bool fromAp = addr && IP_IS_V4(addr) && CaptiveDnsReply::inSubnet(lwip_ntohl(ip_2_ip4(addr)->addr), ap);
    // Static: the lwIP thread's stack is small (4 kB) and only it runs here
    static uint8_t query[MAX_QUERY];
    static uint8_t reply[MAX_QUERY + CaptiveDnsReply::ANSWER];
    const size_t len = p->tot_len <= MAX_QUERY ? pbuf_copy_partial(p, query, p->tot_len, 0) : 0;
    pbuf_free(p);
    const size_t n = fromAp ? CaptiveDnsReply::build(query, len, ap, reply, sizeof(reply)) : 0;
    if (n == 0)
    {
        ignoredCount++;
        return;
    }
    pbuf *out = pbuf_alloc(PBUF_TRANSPORT, (u16_t)n, PBUF_RAM);
    if (!out)
    {
        ignoredCount++;
        return;
    }
    pbuf_take(out, reply, (u16_t)n);
    udp_sendto(upcb, out, addr, port);
    pbuf_free(out);
    answeredCount++;
}

struct Call
{
    tcpip_api_call_data base;
    bool start;
    bool ok;
};

err_t inLwip(tcpip_api_call_data *data)
{
    Call *c = reinterpret_cast<Call *>(data);
    if (!c->start)
    {
        if (udp_pcb *p = pcb.exchange(nullptr))
        {
            udp_remove(p);
        }
        c->ok = true;
        return ERR_OK;
    }
    if (pcb.load())
    {
        c->ok = true;
        return ERR_OK;
    }
    udp_pcb *u = udp_new_ip_type(IPADDR_TYPE_V4);
    if (!u)
    {
        c->ok = false;
        return ERR_MEM;
    }
    if (udp_bind(u, IP4_ADDR_ANY, 53) != ERR_OK)
    {
        udp_remove(u);
        c->ok = false;
        return ERR_USE;
    }
    udp_recv(u, onQuery, nullptr);
    pcb = u;
    c->ok = true;
    return ERR_OK;
}

bool call(bool start)
{
    Call c{};
    c.start = start;
    tcpip_api_call(inLwip, &c.base);
    return c.ok;
}
} // namespace

bool start(uint32_t ap)
{
    apIp = ap;
    return call(true);
}

void stop()
{
    call(false);
}

bool running()
{
    return pcb.load() != nullptr;
}

uint32_t answered()
{
    return answeredCount.load();
}

uint32_t ignored()
{
    return ignoredCount.load();
}
} // namespace CaptiveDns
