/**
 * SMS Gateway Pro
 *
 * Board peripherals the firmware does not use, put into a defined low
 * power state at boot.
 *
 * LTE modem (A7682E, M1 keeps it off): GPIO2 (TPS22965 ON, 100k pull-down)
 * driven LOW, UART2 pins 17 / 5 as inputs (an output on an unpowered modem
 * back-feeds it), NETLIGHT 39 input.
 *
 * LoRa SX1262 (E22-900M22S, not used by this firmware): reset and put into
 * cold-start sleep with raw SPI commands (SX1261/2 datasheet rev 2.1,
 * sections 13.1.1 / 13.5.1), no radio library:
 *   1. RXEN (GPIO4) LOW: the RF switch's receive path off
 *   2. NRST (GPIO32) LOW for 2 ms, then HIGH: the chip boots into STDBY_RC;
 *      wait for BUSY (GPIO34) LOW (datasheet: ~3.5 ms after reset, 20 ms cap)
 *   3. GetStatus: NSS low, 0xC0 0x00, NSS high - the second byte returned is
 *      the status (chip mode bits 6:4, 2 = STDBY_RC); logged as a sign that
 *      the chip answers
 *   4. SetSleep: NSS low, 0x84 0x00, NSS high - sleepConfig 0x00 = cold
 *      start (configuration not retained, ~160 nA), no RTC wake-up
 *   NSS (GPIO15) then stays HIGH: a falling edge on NSS would wake the chip.
 *   NRST stays HIGH (driven). The SPI bus is released afterwards.
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <Arduino.h>
#include "../Data/Logging.h"

namespace Peripherals
{
// First thing in setup(): modem power off, its UART pins as inputs
void modemOff();

// setup(): LoRa radio into cold-start sleep (logged). Returns the status
// byte read before the sleep command (0xFF / 0x00 = no answer)
uint8_t loraSleep(Logger &logger);

// The status byte read by loraSleep(), for /diag/heap
uint8_t loraStatusAtBoot();
} // namespace Peripherals
