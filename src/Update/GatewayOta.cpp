/**
 * SMS Gateway Pro
 *
 * GatewayOta - see GatewayOta.h
 *
 * Copyright Pajenicko s.r.o., Igor Sverma (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "GatewayOta.h"

#include <Preferences.h>
#include <atomic>
#include <esp_ota_ops.h>
#include <mutex>
#include <new>

#include "../Hardware/FlashPermit.h"
#include "../Modem/ModemTask.h"
#include "../Store/StoreTask.h"
#include "../Security/Sha256.h"
#include "../Security/VersionMarker.h"
#include "../config.h"
#include "OtaRecord.h"

#if defined(SMSGW_BENCH_KEY)
// Bench builds only: one throwaway key (BENCH_KEY, a ReleaseKeys::Key) in a
// git-ignored header written next to this file; never in a release
#include "BenchKey.local.h"
#endif

namespace GatewayOta
{
namespace
{
#if defined(SMSGW_BENCH_KEY)
const ReleaseKeys::Key ACTIVE_KEYS[] = {ReleaseKeys::KEYS[0], ReleaseKeys::KEYS[1], BENCH_KEY};
#else
const ReleaseKeys::Key *const ACTIVE_KEYS = ReleaseKeys::KEYS;
#endif

Logger *log = nullptr;
Preferences prefs;
bool prefsOk = false;

std::mutex mtx; // everything below (the AsyncTCP task only tries it)
OtaRecord::Record rec;
GatewayImage::Pending waiting; // an image waiting for the confirmation
const esp_partition_t *waitingPart = nullptr;
GatewayImage::Class waitingCls = GatewayImage::Class::Refused;
uint32_t waitingKey = 0;
uint32_t waitingVersion = 0;
uint8_t expiredDigest[32] = {}; // the last image whose confirmation expired (answer to a late confirm)
bool expiredKnown = false;
std::atomic<bool> writing{false}; // a Writer holds the slot (until conclude() applied its decision)
bool activated = false; // an image was activated: the gateway restarts, no other install
std::atomic<bool> waitingFlag{false};

std::mutex valMtx; // validation state (loop task writes, web task reads)
GatewayImage::Validation validation;
uint8_t markFailures = 0;
uint32_t markRetryAt = 0;
constexpr uint8_t MARK_TRIES = 5;
constexpr uint32_t MARK_RETRY_MS = 10000;
std::atomic<bool> pendingVerify{false};

void logInfo(const String &s)
{
    if (log)
    {
        log->info(s);
    }
}
void logWarning(const String &s)
{
    if (log)
    {
        log->warning(s);
    }
}
void logError(const String &s)
{
    if (log)
    {
        log->error(s);
    }
}

String versionText(uint32_t v)
{
    char t[16];
    snprintf(t, sizeof(t), "%lu.%lu.%lu", (unsigned long)(v >> 16), (unsigned long)((v >> 8) & 0xFF),
             (unsigned long)(v & 0xFF));
    return String(t);
}

// mtx held, loop task
bool saveLocked()
{
    if (!prefsOk)
    {
        return false;
    }
    uint8_t blob[OtaRecord::SIZE];
    OtaRecord::encode(rec, blob);
    FlashWriteGuard guard;
    if (prefs.putBytes("rec", blob, sizeof(blob)) != sizeof(blob))
    {
        logError("Firmware install record could not be saved");
        return false;
    }
    return true;
}

void setLast(const String &text)
{
    OtaRecord::copyText(rec.last, sizeof(rec.last), text.c_str());
}

bool invalidState(const esp_partition_t *p)
{
    esp_ota_img_states_t st;
    return p && esp_ota_get_state_partition(p, &st) == ESP_OK &&
           (st == ESP_OTA_IMG_INVALID || st == ESP_OTA_IMG_ABORTED);
}

const esp_partition_t *byLabel(const char *label)
{
    return label && label[0] ? esp_partition_find_first(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_ANY, label)
                             : nullptr;
}

bool samePart(const esp_partition_t *a, const esp_partition_t *b)
{
    return a && b && a->address == b->address;
}

// A recorded "verified" counts only with a key this build carries
String sigOf(const OtaRecord::Image &img)
{
    const GatewayImage::Class c = (GatewayImage::Class)img.cls;
    char key[12];
    snprintf(key, sizeof(key), "%08lx", (unsigned long)img.key);
    if (c == GatewayImage::Class::Verified)
    {
        for (size_t i = 0; i < keyCount(); i++)
        {
            if (img.key != 0 && keys()[i].keyId == img.key)
            {
                return String("verified (key ") + key + ")";
            }
        }
        return String("signed with a key this build does not carry (") + key + ")";
    }
    if (c == GatewayImage::Class::NoKey)
    {
        return String("unsigned (unknown key ") + key + ")";
    }
    if (c == GatewayImage::Class::Unsigned)
    {
        return "unsigned (confirmed by the admin)";
    }
    return "unknown";
}

// mtx held: the pending record becomes the running one
void finalizeLocked(const char *how)
{
    const esp_partition_t *running = esp_ota_get_running_partition();
    OtaRecord::Image r;
    if (rec.pending.set && running && strcmp(rec.pending.part, running->label) == 0)
    {
        r = rec.pending;
    }
    r.set = 1;
    OtaRecord::copyText(r.ver, sizeof(r.ver), FIRMWARE_VERSION);
    OtaRecord::copyText(r.part, sizeof(r.part), running ? running->label : "");
    rec.running = r;
    rec.pending = OtaRecord::Image();
    setLast("v" + String(FIRMWARE_VERSION) + " validated " + how);
    saveLocked();
}

// The otadata write first; the image counts as valid only when it
// succeeded. A failure is retried from process() (MARK_TRIES in all)
bool markValid(const char *how)
{
    if (!pendingVerify)
    {
        return true;
    }
    esp_err_t err;
    {
        FlashWriteGuard guard; // writes the otadata partition
        err = esp_ota_mark_app_valid_cancel_rollback();
    }
    if (err != ESP_OK)
    {
        uint8_t n;
        {
            std::lock_guard<std::mutex> l(valMtx);
            validation.markDone();
            if (markFailures < 255)
            {
                markFailures++;
            }
            n = markFailures;
            markRetryAt = millis() + MARK_RETRY_MS;
        }
        logError("Marking firmware v" + String(FIRMWARE_VERSION) + " valid failed (" + String(esp_err_to_name(err)) +
                 ", attempt " + String(n) + ")" +
                 (n < MARK_TRIES ? String(" - tried again in ") + String(MARK_RETRY_MS / 1000) + " s"
                                 : String(" - giving up; a restart rolls back to the previous firmware")));
        return false;
    }
    {
        std::lock_guard<std::mutex> l(valMtx);
        validation.markDone();
    }
    pendingVerify = false;
    logInfo("Firmware v" + String(FIRMWARE_VERSION) + " validated " + how + " - no rollback any more");
    std::lock_guard<std::mutex> lock(mtx);
    finalizeLocked(how);
    return true;
}

// The slot's first sector erased: a refused or abandoned image never boots
// (the bootloader may fall back to any valid app image)
void eraseHead(const esp_partition_t *p)
{
    if (!p)
    {
        return;
    }
    FlashWriteGuard guard;
    esp_partition_erase_range(p, 0, 4096);
}

// mtx held, loop task. A waiting image that is given up: erased (never the
// running slot or the boot target) and its record cleared
void dropWaitingLocked(const String &why)
{
    if (!waiting.valid)
    {
        return;
    }
    const esp_partition_t *p = waitingPart;
    waiting = GatewayImage::Pending();
    waitingPart = nullptr;
    waitingFlag = false;
    const bool erase = !writing && p && !samePart(p, esp_ota_get_running_partition()) &&
                       !samePart(p, esp_ota_get_boot_partition());
    if (erase)
    {
        eraseHead(p);
    }
    if (p && strcmp(rec.written, p->label) == 0)
    {
        rec.written[0] = '\0';
    }
    saveLocked();
    logWarning("Firmware image waiting for a confirmation dropped (" + why + ")" +
               (erase ? " - slot " + String(p->label) + " erased" : String("")));
}

// mtx held, loop task
void expireWaitingLocked()
{
    if (!waiting.valid || GatewayImage::confirmLeftMs(waiting, millis()) != 0)
    {
        return;
    }
    memcpy(expiredDigest, waiting.digest, 32);
    expiredKnown = true;
    setLast("not activated: the confirmation expired (10 minutes)");
    dropWaitingLocked("the confirmation expired after 10 minutes");
}

// mtx held, loop task. "" or the reason
String activateLocked(const esp_partition_t *part, GatewayImage::Class cls, uint32_t key, uint32_t fwVersion,
                      const String &how)
{
    if (!part)
    {
        return "no OTA partition";
    }
    OtaRecord::Image p;
    p.set = 1;
    p.cls = (uint8_t)cls;
    if (cls == GatewayImage::Class::Verified || cls == GatewayImage::Class::NoKey)
    {
        OtaRecord::copyText(p.ver, sizeof(p.ver), versionText(fwVersion).c_str());
        p.key = key;
    }
    OtaRecord::copyText(p.part, sizeof(p.part), part->label);
    rec.pending = p;
    rec.written[0] = '\0'; // activated, no abandoned image
    setLast("activated " + String(p.ver[0] ? "v" + String(p.ver) + ", " : String("")) + sigOf(p) + ", " + how);
    if (!saveLocked())
    {
        // Activated anyway: the bootloader's otadata does the rollback; the
        // record only names the image
        logWarning("Firmware install record not saved - activating anyway");
    }
    esp_err_t err;
    {
        FlashWriteGuard guard; // writes the otadata partition
        err = esp_ota_set_boot_partition(part);
    }
    if (err != ESP_OK)
    {
        const bool erase =
            !samePart(part, esp_ota_get_running_partition()) && !samePart(part, esp_ota_get_boot_partition());
        if (erase)
        {
            eraseHead(part);
        }
        logError("Firmware activation failed (esp_ota_set_boot_partition: " + String(esp_err_to_name(err)) + ")" +
                 (erase ? " - slot " + String(part->label) + " erased" : String("")));
        rec.pending = OtaRecord::Image();
        setLast("activation failed: " + String(esp_err_to_name(err)));
        saveLocked();
        return String("activation failed (") + esp_err_to_name(err) + ")";
    }
    activated = true; // the restart follows: no other install meanwhile
    return "";
}

void jsonText(Print &out, const char *s)
{
    out.print('"');
    for (; *s; s++)
    {
        const char c = *s;
        if (c == '"' || c == '\\')
        {
            out.print('\\');
            out.print(c);
        }
        else if ((uint8_t)c < 0x20)
        {
            out.print(' ');
        }
        else
        {
            out.print(c);
        }
    }
    out.print('"');
}
} // namespace

const ReleaseKeys::Key *keys()
{
    return ACTIVE_KEYS;
}

size_t keyCount()
{
#if defined(SMSGW_BENCH_KEY)
    return sizeof(ACTIVE_KEYS) / sizeof(ACTIVE_KEYS[0]);
#else
    return ReleaseKeys::SLOTS;
#endif
}

bool benchBuild()
{
#if defined(SMSGW_BENCH_KEY)
    return true;
#else
    return false;
#endif
}

struct Writer::State
{
    Sha256 hash;
    GatewayImage::Stream<Sha256> stream{VersionMarker::TEXT, VersionMarker::PREFIX_LEN};
};

void begin(Logger &logger)
{
    log = &logger;
    {
        FlashWriteGuard guard; // the namespace is created on the first start
        prefsOk = prefs.begin("smsota", false);
    }
    if (!prefsOk)
    {
        logError("Firmware install record: NVS could not be opened");
    }
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t st;
    const bool verifying =
        running && esp_ota_get_state_partition(running, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY;
    pendingVerify = verifying;
    if (benchBuild())
    {
        logWarning("BENCH BUILD: a throwaway bench key is trusted for firmware signatures - never a release");
    }
    if (GatewayImage::runningVersionOf(FIRMWARE_VERSION) == GatewayImage::VERSION_UNKNOWN)
    {
        logWarning("Firmware version text \"" + String(FIRMWARE_VERSION) +
                   "\" is not maj.min.pat - every verified image needs the admin's confirmation");
    }

    std::lock_guard<std::mutex> lock(mtx);
    if (prefsOk && prefs.isKey("rec"))
    {
        uint8_t blob[OtaRecord::SIZE];
        const size_t n = prefs.getBytes("rec", blob, sizeof(blob));
        if (!OtaRecord::decode(blob, n, rec))
        {
            logWarning("Firmware install record unreadable - starting a new one");
        }
    }
    const esp_partition_t *pp = byLabel(rec.pending.set ? rec.pending.part : nullptr);
    const bool runningIsPending = pp && samePart(pp, running);
    const GatewayImage::Boot boot = GatewayImage::bootOutcome(rec.pending.set, runningIsPending, invalidState(pp));
    const String ver = rec.pending.ver[0] ? "v" + String(rec.pending.ver) : String("the new firmware");
    bool dirty = false;
    switch (boot)
    {
    case GatewayImage::Boot::Running:
        if (verifying)
        {
            if (strcmp(rec.pending.ver, FIRMWARE_VERSION) != 0)
            {
                // Known now (an unsigned image carries no version the
                // installer could read): the old firmware names it after a rollback
                OtaRecord::copyText(rec.pending.ver, sizeof(rec.pending.ver), FIRMWARE_VERSION);
                dirty = true;
            }
            logInfo("Firmware v" + String(FIRMWARE_VERSION) + " (" + sigOf(rec.pending) +
                    ") started after an update - it is validated after " +
                    String(GatewayImage::VALIDATE_AFTER_MS / 1000) +
                    " s of normal operation; a reset before that rolls back to the previous firmware");
        }
        else
        {
            finalizeLocked("at start (no rollback state)");
        }
        break;
    case GatewayImage::Boot::RolledBack:
    {
        const String text = "rolled back from " + ver + " (" + sigOf(rec.pending) + ") - it did not run for " +
                            String(GatewayImage::VALIDATE_AFTER_MS / 1000) + " s; v" + FIRMWARE_VERSION +
                            " runs again";
        logWarning("Firmware update " + text);
        rec.pending = OtaRecord::Image();
        setLast(text);
        dirty = true;
        break;
    }
    case GatewayImage::Boot::NotRunning:
        logInfo("The firmware activated earlier (" + ver +
                ") is not running - replaced by another install, or the activation was interrupted");
        rec.pending = OtaRecord::Image();
        setLast(ver + " did not start (replaced by another install, or the activation was interrupted)");
        dirty = true;
        break;
    case GatewayImage::Boot::Nothing:
        if (verifying)
        {
            logInfo("Firmware v" + String(FIRMWARE_VERSION) +
                    " started after an update by another firmware - it is validated after " +
                    String(GatewayImage::VALIDATE_AFTER_MS / 1000) + " s of normal operation");
        }
        break;
    }
    // The running record describes the running image only while this
    // firmware validated it in this slot (a USB flash resets otadata)
    const bool runningValid = running && esp_ota_get_state_partition(running, &st) == ESP_OK && st == ESP_OTA_IMG_VALID;
    if (rec.running.set && !(verifying && boot == GatewayImage::Boot::Running) &&
        (!runningValid || !running || strcmp(rec.running.part, running->label) != 0 ||
         strcmp(rec.running.ver, FIRMWARE_VERSION) != 0))
    {
        rec.running = OtaRecord::Image();
        dirty = true;
    }
    // An image written and left waiting for a confirmation: erased so it can
    // never boot - unless it runs, otadata starts it, the running image is
    // still being validated (the other slot is its rollback target) or
    // otadata marks the slot VALID
    if (rec.written[0])
    {
        const esp_partition_t *wp = byLabel(rec.written);
        esp_ota_img_states_t wst;
        const bool slotValid = wp && esp_ota_get_state_partition(wp, &wst) == ESP_OK && wst == ESP_OTA_IMG_VALID;
        if (GatewayImage::leftImageErased(wp != nullptr, samePart(wp, running), samePart(wp, esp_ota_get_boot_partition()),
                                          verifying, slotValid))
        {
            eraseHead(wp);
            logWarning("Firmware image written but not confirmed before the restart: slot " + String(wp->label) +
                       " erased - install it again to use it");
            setLast("not activated: the gateway restarted before the confirmation");
        }
        rec.written[0] = '\0';
        dirty = true;
    }
    if (dirty)
    {
        saveLocked();
    }
}

void process(bool webUp, bool healthy)
{
    if (waitingFlag)
    {
        std::unique_lock<std::mutex> lock(mtx, std::try_to_lock);
        if (lock.owns_lock())
        {
            expireWaitingLocked();
        }
    }
    if (!pendingVerify)
    {
        return;
    }
    bool due;
    {
        std::lock_guard<std::mutex> l(valMtx);
        if (!validation.done())
        {
            due = validation.step(millis(), webUp, healthy);
        }
        else
        {
            due = markFailures > 0 && markFailures < MARK_TRIES && (int32_t)(millis() - markRetryAt) >= 0;
        }
    }
    if (due)
    {
        markValid("after 120 s of normal operation");
    }
}

void beforeRestart(const char *why)
{
    // The modem finishes its operation in progress (at most the CMGS
    // timeout) and powers down cleanly (design 3.1)
    Modem::prepareRestart(120000);
    // The result of a part in flight is recorded before the restart
    StoreTask::prepareRestart(5000);
    if (pendingVerify)
    {
        logWarning("Restarting (" + String(why) + ") before firmware v" + String(FIRMWARE_VERSION) +
                   " was validated - the bootloader rolls back to the previous firmware");
    }
}

GatewayImage::RestartGate restartGate(uint32_t waitedMs)
{
    bool failed = false;
    const bool p = validationPending(nullptr, &failed);
    return GatewayImage::restartGate(p, failed, waitedMs);
}

String pendingText(uint32_t leftS, bool failed)
{
    if (failed)
    {
        return "marking the running firmware valid failed - a restart rolls back to the previous firmware; "
               "install after that";
    }
    return leftS ? "the running firmware is still being validated (about " + String((unsigned long)leftS) +
                       " s left) - install after that"
                 : String("marking the running firmware valid is being retried - install after that");
}

bool validationPending(uint32_t *leftS, bool *failed)
{
    const bool p = pendingVerify;
    if (leftS || failed)
    {
        std::lock_guard<std::mutex> l(valMtx);
        if (leftS)
        {
            *leftS = p ? validation.leftS(millis()) : 0;
        }
        if (failed)
        {
            *failed = p && markFailures >= MARK_TRIES;
        }
    }
    return p;
}

void signedOnlyOn()
{
    std::lock_guard<std::mutex> lock(mtx);
    if (waiting.valid && !waiting.signedImage)
    {
        setLast("not activated: \"Signed images only\" was switched on");
        dropWaitingLocked("\"Signed images only\" was switched on");
    }
}

// --- Writer ----------------------------------------------------------------------------

Writer::Writer() = default;

Writer::~Writer()
{
    abort();
}

// No lock needed (an atomic flag): the AsyncTCP task calls it on abort
void Writer::releaseSlot()
{
    handle_ = 0;
    st_.reset();
    if (owns_)
    {
        owns_ = false;
        writing = false;
    }
}

bool Writer::begin(String &error)
{
    uint32_t left = 0;
    bool failed = false;
    if (validationPending(&left, &failed))
    {
        error = pendingText(left, failed);
        return false;
    }
    const esp_partition_t *p = esp_ota_get_next_update_partition(nullptr);
    if (!p)
    {
        error = "no OTA partition";
        return false;
    }
    {
        // Never waits in the AsyncTCP task: the loop task may hold the lock
        // across an NVS write
        std::unique_lock<std::mutex> lock(mtx, std::try_to_lock);
        if (!lock.owns_lock())
        {
            error = "the firmware module is busy - try again";
            return false;
        }
        if (activated)
        {
            error = "a firmware update was just activated - the gateway restarts";
            return false;
        }
        if (writing)
        {
            error = "another firmware update is running";
            return false;
        }
        // An image waiting for its confirmation is given up: the slot is
        // written again. Its "written" record stays (cleared by the next
        // conclude(), or acted on at the next start - harmless either way)
        if (waiting.valid)
        {
            waiting = GatewayImage::Pending();
            waitingPart = nullptr;
            waitingFlag = false;
        }
        writing = true;
        owns_ = true;
        part_ = p;
    }
    st_.reset(new (std::nothrow) State());
    if (!st_)
    {
        releaseSlot();
        error = "not enough memory for the firmware check";
        return false;
    }
    esp_ota_handle_t h = 0;
    // Sequential: each sector is erased when the write reaches it (no
    // multi-second erase of the whole slot up front)
    esp_err_t err = esp_ota_begin(part_, OTA_WITH_SEQUENTIAL_WRITES, &h);
    if (err != ESP_OK)
    {
        releaseSlot();
        error = err == ESP_ERR_OTA_ROLLBACK_INVALID_STATE
                    ? String("the running firmware is still being validated - install again in two minutes")
                    : String("esp_ota_begin failed (") + esp_err_to_name(err) + ")";
        return false;
    }
    handle_ = h;
    received_ = 0;
    headLen_ = 0;
    haveOutcome_ = false;
    outcome_ = GatewayImage::Outcome();
    return true;
}

bool Writer::writeFlash(const uint8_t *data, size_t len, String &error)
{
    // AsyncTCP task: never waits for the permit (Hardware/FlashPermit.h)
    const bool held = FlashPermit::tryAcquireForWrite();
    const esp_err_t err = esp_ota_write(handle_, data, len);
    FlashPermit::releaseAfterWrite(held);
    if (err != ESP_OK)
    {
        abort();
        error = String("flash write failed (") + esp_err_to_name(err) + ")";
        return false;
    }
    return true;
}

bool Writer::write(const uint8_t *data, size_t len, String &error)
{
    if (!handle_ || haveOutcome_)
    {
        error = "no firmware write in progress";
        return false;
    }
    if (len == 0)
    {
        return true;
    }
    if (received_ + len > part_->size)
    {
        abort();
        error = "the file is larger than the firmware slot";
        return false;
    }
    received_ += len;
    st_->stream.feed(data, len, st_->hash);
    // The image header is checked against this chip before anything is written
    if (headLen_ < GatewayImage::HEADER_SIZE)
    {
        const size_t take = std::min(GatewayImage::HEADER_SIZE - headLen_, len);
        memcpy(head_ + headLen_, data, take);
        headLen_ += take;
        data += take;
        len -= take;
        if (headLen_ < GatewayImage::HEADER_SIZE)
        {
            return true;
        }
        switch (GatewayImage::checkHead(head_, headLen_, CONFIG_IDF_FIRMWARE_CHIP_ID))
        {
        case GatewayImage::HeadError::None:
            break;
        case GatewayImage::HeadError::OtherChip:
            abort();
            error = "the firmware is for another chip (" BOARD_NAME " expected)";
            return false;
        default:
            abort();
            error = "not an ESP32 firmware image";
            return false;
        }
        if (!writeFlash(head_, headLen_, error))
        {
            return false;
        }
    }
    return len ? writeFlash(data, len, error) : true;
}

GatewayImage::Outcome Writer::finish()
{
    if (haveOutcome_)
    {
        return outcome_;
    }
    haveOutcome_ = true;
    if (!handle_ || !st_)
    {
        snprintf(outcome_.text, sizeof(outcome_.text), "no firmware write in progress");
        return outcome_;
    }
    if (headLen_ < GatewayImage::HEADER_SIZE)
    {
        abort();
        snprintf(outcome_.text, sizeof(outcome_.text), "file too short for a firmware image");
        return outcome_;
    }
    // A multipart upload ends at its boundary: no announced length
    outcome_ = st_->stream.finish(st_->hash, 0, BOARD_SIGN_TARGET, keys(), keyCount());
    st_.reset(); // the SHA engine is free before the image check
    if (outcome_.cls == GatewayImage::Class::Refused)
    {
        // Erased while the slot is still claimed (as below), then released
        eraseHead(part_);
        abort();
        return outcome_;
    }
    esp_err_t err;
    {
        FlashWriteGuard guard;
        err = esp_ota_end(handle_); // the image check (segments, checksum, SHA-256); frees the handle
    }
    handle_ = 0;
    if (err != ESP_OK)
    {
        eraseHead(part_);
        releaseSlot();
        outcome_.cls = GatewayImage::Class::Refused;
        outcome_.severe = false;
        snprintf(outcome_.text, sizeof(outcome_.text), "the firmware image is damaged or incomplete (%s)",
                 esp_err_to_name(err));
        return outcome_;
    }
    // writing stays set until conclude() decided (no other writer meanwhile)
    return outcome_;
}

void Writer::abort()
{
    if (handle_)
    {
        esp_ota_abort(handle_);
        handle_ = 0;
    }
    releaseSlot();
}

Result conclude(Writer &w, const GatewayImage::Outcome &o, uint64_t session, bool signedOnly)
{
    Result r;
    GatewayImage::digestHex(o.digest, r.digestHex);
    const uint32_t runningVersion = GatewayImage::runningVersionOf(FIRMWARE_VERSION);
    r.action = GatewayImage::activation(o.cls, signedOnly, o.fwVersion, runningVersion);
    const bool downgrade = GatewayImage::isDowngrade(o.cls, o.fwVersion, runningVersion);
    const esp_partition_t *part = w.partition();
    std::lock_guard<std::mutex> lock(mtx);
    struct Release
    {
        Writer &w;
        ~Release() { w.releaseSlot(); }
    } release{w};
    if (!w.owns_ && r.action != GatewayImage::Activation::Refuse)
    {
        r.action = GatewayImage::Activation::Refuse;
        r.message = "Firmware refused: the write did not complete";
        logError(r.message);
        return r;
    }
    if (r.action == GatewayImage::Activation::Refuse && o.cls != GatewayImage::Class::Refused && w.owns_)
    {
        eraseHead(part); // a valid image, not activated: it must not boot either
    }
    switch (r.action)
    {
    case GatewayImage::Activation::Activate:
    {
        String err = activateLocked(part, o.cls, o.keyId, o.fwVersion, "upload");
        if (err.length() > 0)
        {
            r.message = "Firmware " + String(o.text) + " but " + err;
            logError("Firmware upload: " + r.message);
            r.action = GatewayImage::Activation::Refuse;
            return r;
        }
        r.activated = true;
        r.message = "Firmware v" + versionText(o.fwVersion) + " " + o.text +
                    (o.fwVersion == runningVersion ? " (the same version - reinstalled)" : "") +
                    " - activated, the gateway restarts";
        logInfo("Firmware upload: " + r.message);
        return r;
    }
    case GatewayImage::Activation::Confirm:
        waiting = GatewayImage::Pending();
        waiting.valid = true;
        memcpy(waiting.digest, o.digest, 32);
        waiting.length = o.length;
        waiting.session = session;
        waiting.createdMs = millis();
        waiting.signedImage = downgrade;
        waitingPart = part;
        waitingCls = o.cls;
        waitingKey = o.keyId;
        waitingVersion = o.fwVersion;
        waitingFlag = true;
        OtaRecord::copyText(rec.written, sizeof(rec.written), part ? part->label : "");
        if (downgrade)
        {
            r.message = "Firmware image " + String(o.text) + " is v" + versionText(o.fwVersion) + " (running v" +
                        FIRMWARE_VERSION + ") - written but not activated; confirm within 10 minutes to install it";
        }
        else
        {
            r.message = "Firmware image " + String(o.text) + " (" + String((unsigned long)o.length) +
                        " B) written but not activated - confirm it within 10 minutes to install it";
        }
        logWarning("Firmware upload: " + r.message + " (SHA-256 " + String(r.digestHex).substring(0, 16) + "...)");
        setLast(String("waiting for confirmation: ") + o.text);
        saveLocked();
        return r;
    case GatewayImage::Activation::Refuse:
    default:
        r.message = o.cls == GatewayImage::Class::Refused
                        ? "Firmware refused: " + String(o.text)
                        : "Firmware refused: " + String(o.text) + " image - \"Signed images only\" is on";
        if (o.severe)
        {
            logError("Firmware upload: " + r.message);
        }
        else
        {
            logWarning("Firmware upload: " + r.message);
        }
        setLast(String("refused: ") + (o.cls == GatewayImage::Class::Refused ? o.text : "unsigned, \"Signed images only\" on"));
        saveLocked();
        return r;
    }
}

String confirm(const char *digestHex, uint64_t session, bool signedOnly)
{
    uint8_t digest[32];
    if (!GatewayImage::parseDigest(digestHex, digest))
    {
        return "no image named (64 hex digits of its SHA-256 expected)";
    }
    std::lock_guard<std::mutex> lock(mtx);
    expireWaitingLocked();
    GatewayImage::Confirm c = GatewayImage::checkConfirm(waiting, digest, session, millis(), signedOnly);
    if (c == GatewayImage::Confirm::None && expiredKnown && memcmp(expiredDigest, digest, 32) == 0)
    {
        c = GatewayImage::Confirm::Expired;
    }
    if (c != GatewayImage::Confirm::Ok)
    {
        if (c == GatewayImage::Confirm::SignedOnly)
        {
            setLast("not activated: \"Signed images only\" is on");
            dropWaitingLocked(GatewayImage::confirmText(c));
        }
        logWarning(String("Firmware confirmation refused: ") + GatewayImage::confirmText(c));
        return GatewayImage::confirmText(c);
    }
    if (activated)
    {
        return "a firmware update was just activated - the gateway restarts";
    }
    if (writing)
    {
        return "another firmware update is running";
    }
    const esp_partition_t *part = waitingPart;
    const GatewayImage::Class cls = waitingCls;
    const uint32_t key = waitingKey;
    const uint32_t version = waitingVersion;
    waiting = GatewayImage::Pending(); // one confirmation, one activation
    waitingPart = nullptr;
    waitingFlag = false;
    String err = activateLocked(part, cls, key, version, "confirmed by the admin");
    if (err.length() > 0)
    {
        logError("Firmware confirmation: " + err);
        return err;
    }
    char hex[65];
    GatewayImage::digestHex(digest, hex);
    logWarning("Firmware image (SHA-256 " + String(hex).substring(0, 16) +
               "...) activated after the admin's confirmation - the gateway restarts");
    return "";
}

View view(uint64_t session)
{
    View v;
    const esp_partition_t *running = esp_ota_get_running_partition();
    v.validating = validationPending(&v.validateLeftS, &v.validateFailed);
    std::unique_lock<std::mutex> lock(mtx, std::try_to_lock);
    if (!lock.owns_lock())
    {
        v.runningSig = "(busy)";
        return v; // never waits in the AsyncTCP task
    }
    if (v.validating && rec.pending.set && running && strcmp(rec.pending.part, running->label) == 0)
    {
        v.runningSig = sigOf(rec.pending);
    }
    else if (rec.running.set && running && strcmp(rec.running.ver, FIRMWARE_VERSION) == 0 &&
             strcmp(rec.running.part, running->label) == 0)
    {
        v.runningSig = sigOf(rec.running);
    }
    else
    {
        v.runningSig = "unknown (installed over USB or by another firmware)";
    }
    if (waiting.valid)
    {
        const uint32_t left = GatewayImage::confirmLeftMs(waiting, millis());
        char hex[65];
        GatewayImage::digestHex(waiting.digest, hex);
        v.waiting = left > 0;
        v.waitingMine = session != 0 && session == waiting.session;
        v.waitingDigest = hex;
        v.waitingLeftS = left / 1000;
        String kind;
        if (waiting.signedImage)
        {
            kind = "verified, older version v" + versionText(waitingVersion);
        }
        else
        {
            kind = waitingCls == GatewayImage::Class::NoKey ? "unsigned (unknown key)" : "unsigned";
        }
        v.waitingText = kind + ", " + String((unsigned long)waiting.length) + " B, SHA-256 " +
                        String(hex).substring(0, 16) + "...";
    }
    v.lastText = rec.last;
    return v;
}

void printDiagJson(Print &out)
{
    View v = view(0);
    out.print("{\"version\":");
    jsonText(out, FIRMWARE_VERSION);
    out.print(",\"installed\":");
    jsonText(out, v.runningSig.c_str());
    out.printf(",\"validating\":%s,\"validateLeftS\":%lu,\"validateFailed\":%s,\"waitingConfirm\":%s,"
               "\"confirmLeftS\":%lu,\"bench\":%s,\"last\":",
               v.validating ? "true" : "false", (unsigned long)v.validateLeftS, v.validateFailed ? "true" : "false",
               v.waiting ? "true" : "false", (unsigned long)v.waitingLeftS, benchBuild() ? "true" : "false");
    jsonText(out, v.lastText.c_str());
    out.print(",\"keys\":[");
    bool first = true;
    for (size_t i = 0; i < keyCount(); i++)
    {
        if (keys()[i].keyId != 0)
        {
            out.printf("%s\"%08lx\"", first ? "" : ",", (unsigned long)keys()[i].keyId);
            first = false;
        }
    }
    out.print("]}");
}
} // namespace GatewayOta
