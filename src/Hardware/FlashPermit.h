/**
 * SMS Gateway Pro
 *
 * Flash write permit (design section 2, "Zamek flash/UART")
 *
 * Erasing or programming the flash stops both CPU cores' code fetch for
 * tens of milliseconds (a sector erase >= 40 ms). The modem UART has no
 * flow control and its 128-byte RX FIFO overflows in ~11 ms at 115200 Bd,
 * so a long modem answer read during a flash write loses bytes. The rules:
 *
 * - Every flash writer (LittleFS, NVS, otadata) takes the permit first with
 *   FlashWriteGuard, before any other lock (lock order: permit, then the
 *   configuration mutex). It waits at most WRITER_TIMEOUT_MS and then
 *   writes anyway (logged): a garbled modem answer is detected and read
 *   again, a lost setting is not. Nested guards of a task that is already
 *   writing without the permit do not wait again.
 * - The modem task (Modem/ModemTask.h) holds the permit around commands
 *   with long answers (CMGL, CMGR, CPMS?, COPS?, CSCA?, ATI) with
 *   acquireForModem() and never while waiting for CMGS or while it hands
 *   records to the sink (they are delivered after the permit is released);
 *   after every writer section it resynchronises its parser
 *   (writeSectionsClosed()). It opens no write section itself.
 * - The firmware upload (OTA) writes for minutes from the AsyncTCP task: it
 *   puts the gateway into quiesce mode (no new modem scans or CMGS, the API
 *   answers "maintenance"), which ends with the upload or after its receive
 *   timeout (quiesced()), and every chunk tries the permit without waiting
 *   (tryAcquireForWrite()): it is free unless the modem task is still
 *   finishing a long answer it started before the upload; then the chunk is
 *   written anyway (counted) and the modem task sees the overflow and reads
 *   again.
 * - The AsyncTCP task never takes the permit (it must never block): web
 *   settings are saved by the loop task (Web/LoopJobs.h).
 * - Not covered: flash writes inside ESP-IDF (PHY calibration data). WiFi
 *   credential persistence is switched off (Network/Uplink.cpp).
 *
 * Taken over from the expLORA gateway firmware, without its radio hold.
 *
 * Copyright Pajenicko s.r.o., Igor Sverma (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#pragma once

#include <Arduino.h>
#include "../Data/Logging.h"

namespace FlashPermit
{
constexpr uint32_t WRITER_TIMEOUT_MS = 1500; // writer wait before writing anyway

void setLogger(Logger *logger);

// Writer side (recursive: nested guards in one task are fine). Returns false
// after a timeout; the write section is open either way and must be closed
// with releaseAfterWrite(<return value>)
bool acquireForWrite(uint32_t timeoutMs = WRITER_TIMEOUT_MS);
void releaseAfterWrite(bool permitHeld);

// AsyncTCP task (firmware upload chunks): takes the permit if it is free,
// never waits. The write section is open either way; close it with
// releaseAfterWrite(<return value>)
bool tryAcquireForWrite();

// Modem task: holds the permit around a long modem answer (no write
// section). false = not granted within timeoutMs (the command waits for
// later); waited = another holder had it at first
bool acquireForModem(uint32_t timeoutMs, bool &waited);
void releaseForModem();

// Write sections open now / closed since boot (a change tells the modem
// parser that a write may have overrun the UART FIFO)
uint32_t writeSectionsOpen();
uint32_t writeSectionsClosed();

// Diagnostics (/diag/heap)
uint32_t writerWaits();    // writers that had to wait for another holder
uint32_t writerTimeouts(); // writers that gave up waiting and wrote anyway
uint32_t longestSectionMs(); // longest outermost write section since boot
uint32_t unpermittedChunks(); // upload chunks written while the modem task held the permit

// Quiesce mode (OTA): begin() with an idle timeout returns the period's
// token, touch() on progress (each received chunk), end(token) when that
// upload is over - a stale end (the finished upload's job) never ends a
// newer upload's period. quiesced() also ends by itself once idleMs passed
// without a touch (a stalled upload)
uint32_t beginQuiesce(uint32_t idleMs);
void touchQuiesce();
void endQuiesce(uint32_t token);
bool quiesced();
uint32_t quiesceCount(); // quiesce periods since boot
} // namespace FlashPermit

// RAII guard for a flash write section
class FlashWriteGuard
{
public:
    FlashWriteGuard() : held(FlashPermit::acquireForWrite()) {}
    ~FlashWriteGuard() { FlashPermit::releaseAfterWrite(held); }
    FlashWriteGuard(const FlashWriteGuard &) = delete;
    FlashWriteGuard &operator=(const FlashWriteGuard &) = delete;

private:
    bool held;
};
