/**
 * SMS Gateway Pro
 *
 * MessageStore - the durable message store (design 3.4, 3.5, 4): the
 * archive streams in/ and out/, the outbox with ob/<id>, the state log
 * with its checkpoint, reasm/, acks and meta, plus every RAM index built
 * on them. Pure C++ over Store::Fs (no Arduino, no tasks): the StoreTask
 * (Store/StoreTask.h) is its only caller on the device - one thread, so
 * the store needs no locks - and the native tests run it against an
 * in-memory file system with crash injection at every file operation and
 * at every named point of the multi-file sequences.
 *
 * Layout under ROOT ("/ms"; a wipe of the message store removes only it):
 *   ob/<id>          one immutable file per outgoing message (max 150)
 *   state.log        state changes (Store/Records.h), checkpoint at 32 kB
 *   state.ckp        the whole state (tmp + rename), + state.tmp
 *   reasm/<hash>     one file per received part of a multi-part message (max 64)
 *   in/<seg>         archive of received messages (64 kB segments)
 *   out/<seg>        archive of sent / final messages
 *   out/<seg>.st     its sidecar (fixed 16 B entry per snapshot)
 *   acks             inbox acknowledgement bitmap (tmp + rename)
 *   meta             instance id, id high-water marks, the next segment
 *                    number, persistent counters, the summaries of the
 *                    sealed segments (tmp + rename at every rotation /
 *                    eviction)
 *
 * Write orders (each step is one atomic Fs call; a crash between two
 * steps is repaired at boot by the reconciliation of design 4.5):
 * - received single message: in/ snapshot (sync) -> ack to the modem;
 * - received part: reasm/<hash> (sync) -> ack; group complete: in/
 *   snapshot with all TPDUs (sync) -> delete the part files (boot: parts
 *   whose hash is in the in/ dedup window are deleted);
 * - status report: sidecar entry rewritten (archived) -> "report" log
 *   record -> in/ REPORT record (dedup / audit) -> ack;
 * - new message: ob/<id> -> "queued" log record -> accepted (boot: an
 *   ob/ without its queued record is deleted - the client got no 202);
 * - a part: "sending" log record -> AT+CMGS -> result record (boot: a
 *   part still sending becomes unknown, never sent again);
 * - archive: out/ snapshot -> sidecar entry -> "archived" record -> delete
 *   ob/<id> (boot: a snapshot without a sidecar entry gets one from the
 *   segment; an outbox message whose snapshot is in out/ keeps the
 *   archive and drops ob/);
 * - checkpoint: state.tmp -> rename to state.ckp -> remove state.log
 *   (boot: only log records with seq > the checkpoint's are replayed);
 * - rotation: meta (next segment number) -> first record of the new
 *   segment; eviction: "segdrop" (out/) -> sidecar -> segment -> meta
 *   (boot: summaries of missing segments dropped, unknown segment files
 *   scanned).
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

#include "../Sms/Pdu.h"
#include "../Sms/PduSubmit.h"
#include "EventQueue.h"
#include "Fs.h"
#include "Indexes.h"
#include "MsgStatus.h"
#include "Outbox.h"
#include "Reasm.h"
#include "Records.h"
#include "Reports.h"
#include "Segments.h"

namespace Store
{
// Named fault points of the multi-file sequences (bench fault injection,
// native crash tests): the hook is called at each; it may not return
using FaultHook = void (*)(const char *point);
void setFaultHook(FaultHook hook);
extern const char *const FAULT_POINTS[];
extern const size_t FAULT_POINT_COUNT;

// Log sink: level 0 info, 1 warning, 2 error. Never message text; numbers masked
using LogFn = void (*)(void *ctx, int level, const char *text);

constexpr uint32_t LOG_CHECKPOINT_BYTES = 32768;
constexpr uint16_t STORAGE_ERROR = 0xFFFF; // lastError of a part failed because ob/ was missing / unreadable

// Message store counters and alarms (/diag/store, the Status page)
struct Stats
{
    uint64_t instanceId = 0;
    bool ready = false;
    uint32_t rebuildMs = 0; // set by the caller
    uint32_t costHour = 0, costDay = 0; // parts sent this hour / day, all keys (set by the caller: needs the clock)
    uint32_t inSegments = 0, outSegments = 0;
    uint32_t inBlocks = 0, outBlocks = 0, inQuota = 0, outQuota = 0;
    uint32_t outbox = 0, reasm = 0, reports = 0, idem = 0, dedup = 0;
    uint32_t nextInId = 0, nextOutId = 0, nextSeg = 0;
    uint32_t logBytes = 0, seq = 0;
    uint32_t stored = 0, duplicates = 0, reportsMatched = 0, reportsUnmatched = 0;
    uint32_t reportsDropped = 0, unackedEvicted = 0, evictions = 0, checkpoints = 0;
    uint32_t ioErrors = 0, tornTails = 0, reconciled = 0;
    uint32_t logTornRecords = 0; // incomplete last state.log records dropped (a cut write or a damaged length)
    uint32_t fsWrites = 0, fsBytes = 0; // mutating Fs calls / bytes since boot
    uint32_t enqueued = 0, archived = 0, partsSent = 0;
    bool alarmStorage = false;   // an I/O error (storage.error)
    bool alarmUnacked = false;   // unacknowledged messages were evicted (inbox.evicted)
    bool alarmStateLost = false; // the checkpoint was damaged: outbox rebuilt from ob/ as unknown
    bool alarmMissingOb = false; // a queued message lost its ob/ file (failed, storage)
    bool alarmCorrupt = false;   // damaged data found and skipped (storage.corrupt)
    uint32_t corruptBytes = 0;   // bytes of damaged records skipped (this boot)
    char lastError[64] = "";
    // Notification events (design 5.7): queued since boot, not queued
    // because the log append failed
    uint32_t eventsQueued = 0, eventsLost = 0;
};

class MessageStore
{
public:
    explicit MessageStore(Fs &fs);
    ~MessageStore() { closeCached(); }

    void setLog(LogFn fn, void *ctx)
    {
        logFn_ = fn;
        logCtx_ = ctx;
    }
    void setQuota(const Quota &q) { quota_ = q; }
    const Quota &quota() const { return quota_; }

    // Boot: rebuild every index and run the reconciliation (design 4.5).
    // freshInstanceId is used when the store is new. false = I/O error
    // (the store stays not ready)
    bool open(const Clock &now, uint64_t freshInstanceId);
    bool ready() const { return ready_; }
    void setRebuildMs(uint32_t ms) { st_.rebuildMs = ms; }

    // Deletes the whole message store and starts a new one (bench / factory reset)
    bool wipe(const Clock &now, uint64_t freshInstanceId);

    // --- inbound (design 3.4) -------------------------------------------------------------------
    enum class InResult : uint8_t
    {
        Stored,     // durably stored: ack to the modem
        Duplicate,  // stored before: ack
        Report,     // a status report: applied (or unmatched) and stored: ack
        IoError,    // nothing acknowledged, nothing dropped (storage.error)
        NotReady,
    };
    InResult storeInbound(const uint8_t *tpdu, size_t n, uint8_t origin, const Clock &now, uint32_t *id = nullptr);

    // --- outbound (design 3.5, 4.1) -------------------------------------------------------------
    struct NewMessage
    {
        const char *to = "";       // "+420..."
        const PduSubmit::Part *parts = nullptr;
        uint8_t count = 0;
        PduSubmit::Encoding encoding = PduSubmit::Encoding::Gsm7;
        bool report = false;
        uint16_t validityMin = 24 * 60;
        uint16_t ttlMin = 60;      // 1 .. 72 h (design 3.5)
        bool high = false;
        uint8_t concatRef = 0;
        uint8_t keyId = 0xFF;      // API key slot (0xFF = none: bench / UI)
        const char *ref = "";
        uint32_t idemKey = 0, idemBody = 0;
        // The caller resolved idemKey already (Api/StoreOps.h: the 24 h
        // retention needs the message's age): no Replay / Conflict here,
        // the key is recorded for the new message (the newest entry wins)
        bool idemChecked = false;
    };
    enum class EnqResult : uint8_t
    {
        Ok,
        Replay,   // the same idempotency key and body: id = the original
        Conflict, // the same key, another body
        Full,     // 150 messages in the outbox
        IoError,
        NotReady,
        Invalid,
    };
    EnqResult enqueue(const NewMessage &m, const Clock &now, uint32_t &id);

    // The next part to send: persists "sending" and copies the part's
    // TPDU (from ob/<id>). false = nothing to send now (or an I/O error,
    // counted; the part is then failed with STORAGE_ERROR)
    bool beginSend(const Clock &now, PduSubmit::Part &part, uint32_t &id, uint8_t &index);
    // The modem task's result for the part begun last
    void sendResult(uint32_t id, uint8_t index, const SendOutcome &o, const Clock &now);
    bool inFlight() const { return flight_.id != 0; }

    enum class CancelResult : uint8_t
    {
        Ok,
        NotFound, // not in the outbox (archived or never existed)
        Conflict, // nothing queued any more / a part being sent
        IoError,
    };
    CancelResult cancel(uint32_t id, const Clock &now);

    // --- inbox acks (design 4.3; POST /api/v1/inbox/ack) -----------------------------------------
    // Acknowledges ids (ids no longer live are ignored); persisted (tmp + rename)
    bool ack(const uint32_t *ids, size_t n, uint32_t &changed);
    // Acknowledged (false for ids not live: evicted / not assigned)
    bool acked(uint32_t id);

    // The storage alarms cleared by the admin (Status page, M6): storage.error,
    // storage.corrupt, storage.state_lost, storage.missing_message,
    // inbox.evicted. RAM only - a new problem raises its alarm again
    void clearAlarms();

    // --- housekeeping ---------------------------------------------------------------------------
    // One small step (archive retry, TTL, reassembly timeout, eviction,
    // checkpoint, report deadlines). true = it did something (call again soon)
    bool housekeeping(const Clock &now);
    bool checkpointDue() const { return logBytes_ > LOG_CHECKPOINT_BYTES; }
    bool checkpoint();
    // A key slot got a new key (or lost its key): its hour / day counters
    // start at 0 (the global ones keep counting). Persisted by a
    // checkpoint (the counters live there, design 4.5); false = the
    // checkpoint failed (RAM reset, the old counts come back after a
    // restart: the safe direction)
    bool resetKeyCost(uint8_t key);

    // --- notification events (design 4.1 "whq", 5.5, 5.7; Store/EventQueue.h) -----------------
    // What the channels want: enabled channels (bit c) and the event
    // classes of each (Notify::F_*). Set before open() (the boot repair of
    // an sms.received lost by a power cut needs it) and on every change of
    // the settings; once the store is open a change of the enabled
    // channels is logged (a channel switched on starts at the next event)
    void setNotifyWanted(uint8_t channels, const uint8_t classes[Notify::CHANNELS]);
    // A system event (modem.down ...): queued when a channel wants it.
    // false = not wanted, or the log append failed (counted)
    bool notifyEvent(Notify::Ev type, uint32_t ref, uint8_t aux, const Clock &now);
    // Channel c is done with every event below next (delivered, given up,
    // filtered out): logged, the queue trimmed
    bool notifyDone(uint8_t channel, uint32_t next);
    const EventQueue &events() const { return whq_; }
    // Ids are reserved in meta in blocks of EVENT_RESERVE (> the queue's
    // 256: one meta write every 1,024 events); eventCeil() = the first id
    // not reserved yet
    static constexpr uint32_t EVENT_RESERVE = 1024;
    uint32_t eventCeil() const { return eventCeil_; }
    EventQueue &eventsRW() { return whq_; } // the in-flight marks (RAM only)
    bool wants(Notify::Ev type) const;
    uint8_t wantsClasses(uint8_t channel) const { return channel < Notify::CHANNELS ? wantClasses_[channel] : 0; }

    // --- reads (Store/StoreRender.h renders them) -----------------------------------------------
    const Outbox &outbox() const { return outbox_; }
    const Reports &reports() const { return reports_; }
    Segments &segments() { return segs_; }
    const Reasm &reasm() const { return reasm_; }
    Fs &fs() { return fs_; }
    uint32_t nextInId() const { return nextInId_; }
    uint32_t nextOutId() const { return nextOutId_; }
    uint32_t openSeg(Stream s) const { return open_[(int)s].seg; }
    const Cost &cost() const { return cost_; }
    // A MAX_RECORD buffer for the caller between two store calls (the
    // renderer: none of the read calls it makes uses this buffer itself)
    uint8_t *scratch() { return rec_; }
    const Idem &idem() const { return idem_; }

    // Reads the record at off of segment seg into rec (cap MAX_RECORD);
    // returns its body length (0 = none / bad). next = offset of the next record
    size_t readRecord(Stream s, uint32_t seg, uint32_t off, uint8_t *rec, uint32_t &next);

    // The next valid record at or after off in an open segment file (fd,
    // size): Ok = rec holds it at `at` (header in rh); End = none; Io = a
    // read failed (nothing may be concluded). A damaged range (CRC or
    // structure) is skipped by searching forward for the next valid
    // header + CRC: skipped = its bytes. torn = the data at off is an
    // incomplete last record at the end of the file (the only "torn tail")
    enum class Scan : uint8_t
    {
        Ok,
        End,
        Io,
    };
    // What the scan saw last (updated on every record found): a record
    // found by searching through damage is taken only if it continues the
    // stream plausibly - its seq (and, in in/, its id) above the last good
    // one by at most the records the damaged bytes can have held, and the
    // record right after it (when one checks there) its successor. A
    // record-shaped block inside user data (an 8-bit SMS can carry one) is
    // skipped
    struct ScanCtx
    {
        bool in = false;      // in/ (ids grow with the records)
        bool haveSeq = false; // prevSeq is known
        bool haveId = false;  // prevId is known (in/)
        uint32_t prevSeq = 0;
        uint32_t prevId = 0;
        uint32_t idCeil = 0; // in/: the next id known before the scan (ids up to it + margin are plausible)
    };
    // The scan context a segment starts with (the seq before it, if known)
    ScanCtx startCtx(Stream s, uint32_t seg) const
    {
        ScanCtx c;
        c.in = s == Stream::In;
        c.idCeil = c.in ? nextInId_ : 0;
        if (seg && seg == baseSeg_[(int)s])
        {
            c.haveSeq = true;
            c.prevSeq = baseSeq_[(int)s];
            c.haveId = s == Stream::In;
            c.prevId = baseId_[(int)s];
        }
        return c;
    }
    // Smallest record a damaged range can have held (header + in body + a
    // short TPDU, padded): bytes / this = an upper bound of lost records
    static constexpr uint32_t MIN_RECORD_BYTES = 32;
    Scan findRecord(int fd, uint32_t size, uint32_t off, uint8_t *rec, RecHeader &rh, uint32_t &at, uint32_t &skipped,
                    bool &torn, ScanCtx &ctx);

    // The sidecar entry ordinal of out/ segment seg (false = none)
    bool readSidecar(uint32_t seg, uint32_t ordinal, SideEntry &e);
    // Entries of the sidecar (Fs::IO_ERROR when it could not be told)
    long sidecarCount(uint32_t seg);
    // Message status of an archived snapshot with its sidecar entry (RAM
    // report table authoritative: an AWAITING part without a table entry
    // counts as dropped)
    StatusResult archivedStatus(const OutView &v, const SideEntry &side, const Clock &now) const;
    StatusResult outboxStatus(const OutEntry &e, const Clock &now) const;

    static void segPath(char *out, size_t cap, Stream s, uint32_t seg);
    static void sidecarPath(char *out, size_t cap, uint32_t seg);

    const Stats &stats();

    // The SHA-256 (first 8 B, little endian) of a TPDU: dedup key and reasm/ file name
    static uint64_t tpduHash(const uint8_t *tpdu, size_t n);

private:
    struct OpenSeg
    {
        uint32_t seg = 0;     // 0 = none yet
        uint32_t size = 0;    // bytes (valid records)
        uint32_t records = 0; // records (out/: = sidecar entries once reconciled)
        uint32_t seq = 0;     // last record seq of the stream
    };
    struct Flight
    {
        uint32_t id = 0;
        uint8_t index = 0;
        uint32_t recipHash = 0;
    };

    // Housekeeping steps; a step that failed waits IO_BACKOFF_S, the
    // others go on (a failing step never starves the rest)
    enum class Step : uint8_t
    {
        Archive,
        Reasm,
        Ttl,
        Evict,
        Usage,
        Checkpoint,
        Count,
    };
    void hold(Step s, const Clock &now);
    bool held(Step s, const Clock &now) const;
    enum class Load : uint8_t
    {
        Ok,
        Missing,
        Damaged,
        Io,
    };

    // logging
    void logf(int level, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
    void ioError(const char *what);

    // fs wrappers (count writes)
    bool fsCreate(const char *p, const void *d, size_t n);
    bool fsAppend(const char *p, const void *d, size_t n);
    bool fsWriteAt(const char *p, uint32_t off, const void *d, size_t n);
    bool fsRemove(const char *p);
    bool fsRename(const char *a, const char *b);
    // false = missing, too large or unreadable; *io = it was a read error
    bool readWhole(const char *p, uint8_t *buf, size_t cap, size_t &n, bool *io = nullptr);
    // One read handle kept open for consecutive reads of the same file (a
    // LittleFS open costs ~10-17 ms, M1); closed before every change to any
    // file (LittleFS refuses to rename / may not show appends to an open file)
    int cachedHandle(const char *path);
    void closeCached();

    // meta / acks
    Load loadMeta();
    bool writeMeta();
    Load loadAcks();
    bool writeAcks();

    // segments
    bool scanSegments(const Clock &now);
    bool scanSegment(Stream s, uint32_t seg, bool isNewest, SegSum &sum, OpenSeg *open);
    bool fillSidecar(uint32_t seg, OpenSeg &o);
    bool rotate(Stream s);
    bool ensureRoom(Stream s, size_t recLen, const Clock &now);
    bool evictOne(Stream s, uint32_t seg);
    bool appendRecord(Stream s, uint8_t *rec, size_t bodyLen, uint32_t &offset);
    bool rebuildDedup();

    // state
    bool loadCheckpoint(const Clock &now);
    bool replayLog(const Clock &now);
    bool applyLog(LogType t, const uint8_t *p, size_t n, const Clock &now, bool live);
    bool logRecord(LogType t, const uint8_t *p, size_t n);
    void resetState();
    // The state (checkpoint / log) was damaged: every part not final is
    // unknown (never sent again), every ob/ message comes back
    bool markStateLost(const Clock &now);
    // Final statuses of the pending reports of id into its sidecar entry
    // (before "archived" removes them from RAM)
    bool syncSidecarReports(uint32_t id, uint32_t seg, uint32_t ordinal);

    // reconciliation
    bool reconcileOutbox(const Clock &now);
    bool loadReasm(const Clock &now);
    bool loadReasmPass(const Clock &now, uint32_t &conflict);

    // inbound
    InResult storeSnapshot(InKind kind, const uint8_t *tpdu, size_t n, uint8_t origin, uint64_t hash,
                           const Clock &now, uint32_t *id);
    InResult storePart(const Pdu::Decoded &m, const uint8_t *tpdu, size_t n, uint8_t origin, uint64_t hash,
                       const Clock &now);
    bool closeGroup(uint32_t group, const Clock &now);
    InResult applyReport(const Pdu::Decoded &m, const uint8_t *tpdu, size_t n, uint8_t origin, uint64_t hash,
                         const Clock &now);
    static void reasmPath(char *out, size_t cap, uint64_t hash);

    // outbound
    static void obPath(char *out, size_t cap, uint32_t id);
    bool logPart(const OutEntry &e, size_t i, uint32_t sentAt, uint32_t recipHash);
    bool archive(OutEntry &e, const Clock &now);
    void addReportEntry(const OutEntry &e, size_t i, uint32_t sentAt, uint32_t recipHash, bool live);

    // notification events
    bool queueEvent(Notify::Ev type, uint32_t ref, uint8_t aux, const Clock &now);
    void noteReceived(uint32_t id, const Clock &now);
    void noteStatus(const OutEntry &e, const Clock &now, bool always);
    bool logChannels();

    Fs &fs_;
    LogFn logFn_ = nullptr;
    void *logCtx_ = nullptr;
    Quota quota_;
    bool ready_ = false;

    uint64_t instanceId_ = 0;
    uint32_t nextInId_ = 1, nextOutId_ = 1, nextSeg_ = 1;
    uint32_t seq_ = 0;        // last state log seq
    uint32_t logBytes_ = 0;
    bool logTorn_ = false;
    uint32_t bootUptime_ = 0;
    uint32_t holdUntil_[(int)Step::Count] = {};
    bool holdOn_[(int)Step::Count] = {};
    uint32_t sendHoldUntil_ = 0; // beginSend waits after a failed state log write
    uint16_t archiveCursor_ = 0;
    bool stateLost_ = false;     // this boot found the state damaged (no ob/ deleted as never accepted)
    bool acksRaised_ = false;    // the acks file raised the next id this boot (meta written)
    uint32_t countedSeg_ = 0;    // in/ segment whose unacknowledged messages are counted already (meta)
    uint32_t idLost_[2] = {};    // damage at the end of a segment: up to this many ids may have been handed out
    uint32_t idLostMax_[2] = {}; // ... above this id (the damaged segment's highest readable id)
    // The open segment of each stream, the seq before it and (in/) the
    // highest id before it (meta, written at rotation)
    uint32_t baseSeg_[2] = {}, baseSeq_[2] = {}, baseId_[2] = {};
    uint32_t lastUsageUp_ = 0;
    bool usageChecked_ = false;
    int rh_ = -1;
    char rhPath_[40] = "";
    OpenSeg open_[2];
    Flight flight_;
    // Snapshots written by an archive() that did not finish (the sidecar
    // entry or the "archived" record failed): a retry goes on from the
    // snapshot, never writes a second one. Full: no new archiving until
    // one of them finished (the messages wait in the outbox)
    struct Arch
    {
        uint32_t id = 0, seg = 0, ordinal = 0;
    };
    static constexpr size_t HALF_ARCHIVED = 4;
    Arch half_[HALF_ARCHIVED];
    Stats st_;
    // persistent counters (meta)
    uint32_t unackedEvicted_ = 0, evictions_ = 0;


    Outbox outbox_;
    Reports reports_;
    Segments segs_;
    Reasm reasm_;
    Dedup dedup_;
    Acks acks_;
    Idem idem_;
    Cost cost_;
    EventQueue whq_;
    // Event ids below this are reserved in meta (written before an id
    // reaches it): after a lost state the ids continue here (never reused)
    uint32_t eventCeil_ = 0;
    uint8_t wantChannels_ = 0;
    uint8_t wantClasses_[Notify::CHANNELS] = {};

    // I/O buffers (static with the object: never on the 8 kB task stack)
    alignas(8) uint8_t rec_[MAX_RECORD];
    // Scratch: meta (<= 1,084 B), checkpoint chunks, reasm parts, file
    // lists (the acks bitmap is written and read in place)
    static constexpr size_t WORK = 1312;
    alignas(8) uint8_t work_[WORK];
};
} // namespace Store
