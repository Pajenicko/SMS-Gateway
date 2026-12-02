/**
 * SMS Gateway Pro
 *
 * CaptiveDns - the captive portal DNS on the access point: a raw lwIP UDP
 * socket on port 53 whose receive callback runs in the lwIP thread and
 * answers there (Network/CaptiveDnsReply.h). Only queries from the access
 * point's subnet are answered; everything else is ignored. No task of its
 * own: the Arduino DNSServer runs on AsyncUDP, whose task (4 kB stack) is
 * never deleted once created - it kept ~6 kB after the access point
 * stopped.
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <cstdint>

namespace CaptiveDns
{
// Loop task. ap: the access point's address (host order)
bool start(uint32_t ap);
void stop();
bool running();
uint32_t answered();
uint32_t ignored(); // from outside the access point's subnet, or malformed
} // namespace CaptiveDns
