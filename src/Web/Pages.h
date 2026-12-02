/**
 * SMS Gateway Pro
 *
 * Pages - the HTML of the admin interface, built into Strings from views
 * the handlers copy beforehand (no lock is held while a page is built).
 * Every value is escaped (Web/HtmlEscape.h). Pages stay small (the largest,
 * System with the time zone list, ~6 kB); the log page is streamed.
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

#include "../Api/ApiConfig.h"
#include "../Data/Logging.h"
#include "../Notify/NotifyTask.h"
#include "../Storage/ConfigCodec.h"

namespace Pages
{
// Page sizes for the heap admission (HeapGuard::stringPagePeak)
constexpr size_t SMALL_PAGE = 3072;
constexpr size_t STATUS_PAGE = 6144; // with the modem and message store sections
constexpr size_t NETWORK_PAGE = 5120;
constexpr size_t SYSTEM_PAGE = 8192; // the time zone list ~5.5 kB
constexpr size_t FIRMWARE_PAGE = 4096;
constexpr size_t KEYS_PAGE = 7168; // 4 keys with their forms + the cost settings
constexpr size_t NOTIFY_PAGE = 12288; // the two channels' status and forms (TLS fields, headers, the CA forms)
constexpr size_t COST_PAGE = 3072;
constexpr size_t SEND_PAGE = 3072;   // + twice the text kept from a refused submit

// The common head (title, navigation; active = the path of the nav entry)
// and foot of every page
void head(String &h, const char *title, const char *active, bool nav = true);
void foot(String &h);

void appendEscaped(String &out, const char *text);
inline void appendEscaped(String &out, const String &text)
{
    appendEscaped(out, text.c_str());
}

struct StatusView
{
    uint32_t uptimeS = 0;
    String resetReason;
    bool bench = false;
    String uplink;        // "Ethernet" / "WiFi" / "none"
    bool ethLink = false;
    int ethSpeed = 0;
    String ethIp, ethGateway;
    bool ethStatic = false;
    String wifi;          // "off" / "connecting to X" / "connected, IP"
    String ap;            // "" or "SMS-GW-..., 10.217.88.1"
    String time;
    bool timeValid = false;
    String power;         // "PoE" / "USB"
    uint32_t heapFree = 0, heapLargest = 0, heapMin = 0;
    String firmwareState; // validation / waiting confirm, "" = nothing
    String configNote;    // settings load note, "" = fine
    String lora;          // LoRa status at boot
    String storage;       // FileSystem::stateText()
    bool storageOk = true;
    String recoveryAp;    // "running ..." / "" when not running
    // Modem (Modem/ModemTask.h)
    String modemState;    // "ready", "registering (for 12 s)", ...
    bool modemOk = false; // ready to send
    String modemError;    // last error, "" = none
    String modemSim;
    String modemNetwork;  // registration + operator
    String modemSignal;   // "CSQ 23 (-67 dBm)"
    String modemStorage;  // "ME 0/180, SIM 3/15"
    String modemInfo;     // model, revision
    String timeSource;    // "NTP" / "mobile network" / "none"
    // Message store (Store/StoreTask.h)
    String storeState;    // "ready (rebuilt in 210 ms)", "rebuilding", "FAILED ..."
    bool storeOk = false;
    String storeIn;       // "3 segments, 41 of 492 blocks, next id 1201"
    String storeOut;
    String storeQueues;   // outbox, reasm, pending reports
    String storeWrites;   // file operations / bytes since boot, the longest
    String storeInstance; // instance id
    // REST API (Web/ApiServer.h)
    String apiKeys;       // "2 of 4"
    String apiRequests;   // requests, 2xx / 4xx / 5xx
    String apiRefused;    // 401, throttled, limits
    String apiUnavailable; // 503 by reason
    String apiCost;       // parts sent this hour / day vs the limits
    bool limitsFrozen = false; // no valid clock: the counters do not roll over
    // Notifications (Notify/NotifyTask.h)
    String webhook;       // "on, idle, backlog 0, 12 delivered" / "off"
    bool webhookOk = true;
    bool insecureTls = false; // a channel with TLS verification off
    String smtp;
    bool smtpOk = true;
    // The alarms at the top of the page: what, and where it is dealt with
    struct Alarm
    {
        const char *cls = "w"; // e (error) / w (warning)
        String text;
        const char *href = nullptr;   // a page that deals with it
        const char *action = nullptr; // its link text
        bool clearable = false;       // a storage alarm: "Clear the storage alarms"
    };
    static constexpr size_t MAX_ALARMS = 16;
    Alarm alarms[MAX_ALARMS];
    size_t alarmCount = 0;
    void alarm(const char *cls, const String &text, const char *href = nullptr, const char *action = nullptr,
               bool clearable = false)
    {
        if (alarmCount < MAX_ALARMS)
        {
            Alarm &a = alarms[alarmCount++];
            a.cls = cls;
            a.text = text;
            a.href = href;
            a.action = action;
            a.clearable = clearable;
        }
    }
};

struct KeysView
{
    Api::Config cfg;      // hashes are never shown
    uint32_t partsHour = 0, partsDay = 0;
    bool timeValid = false;
    bool bench = false;
};

struct SystemView
{
    String timezone;
    bool recoveryAp = false; // setting
    String apName;
    String apPassphrase;     // "" = none (NVS not available)
    bool storageMounted = true;
    String storage;
};

struct NetworkView
{
    ConfigCodec::Settings s;
    bool hasWifiPassword = false;
    bool hasPin = false;
    bool pinRejected = false;
    bool apMode = false;
};

struct FirmwareView
{
    bool signedOnly = false;
    bool bench = false;
    String runningSig;
    bool validating = false;
    uint32_t validateLeftS = 0;
    bool validateFailed = false;
    bool waiting = false;
    bool waitingMine = false;
    String waitingText, waitingDigest;
    uint32_t waitingLeftS = 0;
    String lastText;
    String keys; // "4eba3cf7, ..."
    bool uploadBusy = false;
};

String login(bool hasPassword, const String &error, const char *next);
// storage: "" while mounted, else its state - the page offers formatting
// first (a fresh device's flow, Web/WebForms.h)
String password(bool hasPassword, const String &error, bool apMode, const String &storage);
String status(const StatusView &v);
String network(const NetworkView &v, const String &error);
String system(const SystemView &v, const String &error);
String firmware(const FirmwareView &v);
String keys(const KeysView &v, const String &error);
String cost(const KeysView &v, const String &error);

struct SendView
{
    String to, encoding = "auto";
    // The text to show again after a refusal: the request's own parameter
    // (it lives as long as the request; no copy)
    const char *text = "";
    bool report = false;
    char nonce[17] = ""; // the form's Idempotency-Key (16 hex digits)
    bool bench = false;
    bool timeValid = true;
};
String send(const SendView &v, const String &error);

// The message pages' head (tab "in" / "out") and foot
String msgHead(const char *tab);
String msgFoot();

struct NotifyView
{
    Notify::Config cfg;     // the secret / password are never shown (only whether set)
    NotifyTask::View st;
};
String notify(const NotifyView &v, const String &error);
// The result page of a new webhook secret: shown this once (trusted HTML)
String secretHtml(const char *secret);

// The result page of a new key: the token, shown this once (trusted HTML)
String tokenHtml(const char *token, int slot);

// A result / notice page. message is plain text; extraHtml is trusted
// (built with escaping by the caller). refreshS > 0 reloads back after it
String notice(const String &title, const String &message, const String &back, uint16_t refreshS,
              const String &extraHtml = String());

// The firmware confirmation form (extraHtml of the upload result; built in
// the loop task: the form token's mark is filled in when the page is sent)
String confirmForm(const char *digestHex);

// Log page, streamed: head (the filter: the most detailed level shown,
// 0 = errors .. 4 = all; auto-refresh in s, 0 = off), one entry at a time, tail
String logsHead(int level, unsigned refreshS);
String logEntry(const LogEntry &entry);
String logsTail();
} // namespace Pages
