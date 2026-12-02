/**
 * SMS Gateway Pro
 *
 * GatewayOta - installs this firmware: the upload is written into the other
 * app slot through esp_ota_* (the file is classified while it streams,
 * Update/GatewayImage.h), activation is split from writing, an unsigned
 * image needs the admin's confirmation, and a new firmware is validated
 * before the bootloader stops offering a rollback.
 *
 * Tasks: Writer::begin() / write() run in the AsyncTCP task (the upload's
 * chunks; the gateway is in quiesce mode meanwhile, Hardware/FlashPermit.h,
 * and the module lock is only tried there, never waited for). finish(),
 * conclude(), confirm(), process() and everything that writes NVS / otadata
 * run in the loop task (Web/LoopJobs.h).
 *
 * - finish() checks the tail (signature block) and verifies the image
 *   (esp_ota_end); conclude() activates a Verified image
 *   (esp_ota_set_boot_partition), keeps an unsigned one (or one signed with
 *   an unknown key, or an older verified version) waiting for the
 *   confirmation (10 min, bound to the image and the login session), or
 *   refuses it ("Signed images only", a bad / foreign block): the slot's
 *   first sector is erased so a refused image can never boot. An image left
 *   waiting across a restart is erased at the next start (OtaRecord
 *   "written").
 * - Validation: the precompiled bootloader has
 *   CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE and verifyRollbackLater()
 *   (main.cpp) returns true, so an activated image starts PENDING_VERIFY and
 *   process() marks it valid after 120 s of loop() with the web server up
 *   and the lwIP thread healthy. A reset before that makes the bootloader go
 *   back to the previous firmware, which logs the rollback. A restart never
 *   validates it: a requested restart (web interface, serial console) waits
 *   for the validation, at most 180 s from the first request
 *   (GatewayImage::restartGate), the health restarts do not wait - either
 *   way an unvalidated image is rolled back; beforeRestart() only lets the
 *   modem and the store finish. No install or confirmation starts while the
 *   running image waits for its validation.
 * - No URL download, no update manifest, no automatic updates.
 *
 * Reduced from the expLORA gateway firmware (its install record moved from
 * a LittleFS file into one NVS blob, Update/OtaRecord.h).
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
#include <memory>

#include "../Data/Logging.h"
#include "../Security/ReleaseKeys.h"
#include "GatewayImage.h"

#include <esp_partition.h>

namespace GatewayOta
{
// The keys images are verified with: ReleaseKeys::KEYS, plus a throwaway
// bench key in a bench build (never committed)
const ReleaseKeys::Key *keys();
size_t keyCount();
bool benchBuild();

// setup(), after the logger: the install record against the running image
// (rollback, new firmware waiting for validation, an image left waiting)
void begin(Logger &logger);

// loop(), every pass: validation of a new firmware, expiry of an image
// waiting for its confirmation
void process(bool webUp, bool healthy);

// Every restart (loop task), just before ESP.restart(): the modem and the
// store finish what is in flight. It never validates a firmware waiting
// for its validation (GatewayImage::restartGate: a requested restart waits
// for the validation first; one that goes ahead unvalidated rolls back)
void beforeRestart(const char *why);

// A requested restart (loop task): Now, Wait (for the validation of the
// running firmware) or Rollback (restart unvalidated); waitedMs since the
// request
GatewayImage::RestartGate restartGate(uint32_t waitedMs);

// The running image waits for its validation; leftS = seconds left;
// failed = marking it valid failed (the next restart rolls back)
bool validationPending(uint32_t *leftS = nullptr, bool *failed = nullptr);
// Why no install / confirmation is taken while it waits (from the above)
String pendingText(uint32_t leftS, bool failed);

// "Signed images only" was switched on (loop task): an unsigned image
// waiting for its confirmation is dropped and erased
void signedOnlyOn();

struct Result;

class Writer
{
public:
    Writer();
    ~Writer(); // aborts an unfinished write
    Writer(const Writer &) = delete;
    Writer &operator=(const Writer &) = delete;

    // AsyncTCP task. false: error says why
    bool begin(String &error);
    // AsyncTCP task. false: error says why (the write is aborted then). The
    // image header is held until it is complete and checked against this chip
    bool write(const uint8_t *data, size_t len, String &error);
    // Loop task. The end: tail, signature, esp_ota_end(). Safe to call twice
    GatewayImage::Outcome finish();
    void abort();
    bool active() const { return handle_ != 0; }
    uint64_t received() const { return received_; }
    const esp_partition_t *partition() const { return part_; }
    // Done with the slot: the next writer may start (conclude() calls it)
    void releaseSlot();

    struct State; // hash and stream (heap, only while writing)

private:
    friend Result conclude(Writer &w, const GatewayImage::Outcome &o, uint64_t session, bool signedOnly);

    const esp_partition_t *part_ = nullptr;
    uint32_t handle_ = 0;
    uint64_t received_ = 0;
    uint8_t head_[GatewayImage::HEADER_SIZE] = {};
    size_t headLen_ = 0;
    GatewayImage::Outcome outcome_;
    bool haveOutcome_ = false;
    std::unique_ptr<State> st_;
    bool owns_ = false; // holds the install slot (one writer at a time)
    bool writeFlash(const uint8_t *data, size_t len, String &error);
};

// What conclude() did
struct Result
{
    GatewayImage::Activation action = GatewayImage::Activation::Refuse;
    bool activated = false; // the boot partition points to the new image: restart
    String message;         // for the page / log
    char digestHex[65] = "";
};

// Loop task, after finish(): activate / wait for a confirmation / refuse.
// session: the login session that wrote it (WebAuth::sessionTag)
Result conclude(Writer &w, const GatewayImage::Outcome &o, uint64_t session, bool signedOnly);

// Loop task, POST /firmware/confirm: activates the waiting image. "" =
// activated (restart), else the reason
String confirm(const char *digestHex, uint64_t session, bool signedOnly);

// For the Firmware page
struct View
{
    String runningSig;             // how the running image was installed
    bool validating = false;
    uint32_t validateLeftS = 0;
    bool validateFailed = false;
    bool waiting = false;          // an image waits for a confirmation
    bool waitingMine = false;      // ... from this session
    String waitingText;            // "unsigned, 1830144 B, SHA-256 ab12..."
    String waitingDigest;          // 64 hex
    uint32_t waitingLeftS = 0;
    String lastText;               // last install result
};
View view(uint64_t session);

// /diag/heap "update" object
void printDiagJson(Print &out);
} // namespace GatewayOta
