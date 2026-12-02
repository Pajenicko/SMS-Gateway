/**
 * SMS Gateway Pro
 *
 * Pages - see Pages.h
 *
 * Copyright Pajenicko s.r.o. (C) 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 */

#include "Pages.h"

#include <time.h>

#include "../Data/TimeZones.h"
#include "../config.h"
#include "HtmlEscape.h"
#include "WebAssets.h"

// The session's form token goes here (WebPortal fills it in when it sends
// the page; Store::FORM_MARK, Web/WebForms.h)
#define FM "\x01"
// ... and the bare token (a query string)
#define FT "\x02"

namespace Pages
{
void appendEscaped(String &out, const char *text)
{
    HtmlEscape::appendHtml(out, text);
}

namespace
{
struct NavItem
{
    const char *path;
    const char *label;
};
const NavItem NAV[] = {
    {"/", "Status"},         {"/msg/in", "Messages"},     {"/send", "Send test SMS"}, {"/keys", "API keys"},
    {"/cost", "Cost protection"}, {"/notify", "Notifications"}, {"/network", "Network"},     {"/system", "System"},
    {"/firmware", "Firmware"}, {"/logs", "Logs"},
};

} // namespace

void head(String &h, const char *title, const char *active, bool nav)
{
    char token[12];
    snprintf(token, sizeof(token), "%08lx", (unsigned long)WebAssets::TOKEN);
    h += "<!DOCTYPE html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,"
         "initial-scale=1'><title>";
    appendEscaped(h, title);
    h += " - SMS Gateway</title><link rel=stylesheet href='/a.css?v=";
    h += token;
    h += "'></head><body><header><b>SMS Gateway</b>";
    if (nav)
    {
        h += "<nav>";
        for (const NavItem &n : NAV)
        {
            h += "<a href='";
            h += n.path;
            h += "'";
            if (active && strcmp(active, n.path) == 0)
            {
                h += " class=on";
            }
            h += ">";
            h += n.label;
            h += "</a>";
        }
        h += "<a href='/logout'>Log out</a></nav>";
    }
    h += "</header><main>";
}

void foot(String &h)
{
    char token[12];
    snprintf(token, sizeof(token), "%08lx", (unsigned long)WebAssets::TOKEN);
    h += "</main><footer>SMS Gateway v" FIRMWARE_VERSION " - " BOARD_NAME "</footer><script src='/a.js?v=";
    h += token;
    h += "'></script></body></html>";
}

namespace
{

void error(String &h, const String &e)
{
    if (e.length())
    {
        h += "<p class=e>";
        appendEscaped(h, e);
        h += "</p>";
    }
}

void row(String &h, const char *key, const String &value, const char *cls = nullptr)
{
    h += "<tr><td>";
    h += key;
    h += "</td><td";
    if (cls)
    {
        h += " class=";
        h += cls;
    }
    h += ">";
    appendEscaped(h, value);
    h += "</td></tr>";
}

void input(String &h, const char *label, const char *id, const char *type, const char *value,
           const char *extra = "")
{
    h += "<label for=";
    h += id;
    h += ">";
    h += label;
    h += "</label><input type=";
    h += type;
    h += " id=";
    h += id;
    h += " name=";
    h += id;
    h += " value='";
    appendEscaped(h, value);
    h += "' ";
    h += extra;
    h += ">";
}

void checkbox(String &h, const char *label, const char *id, bool checked)
{
    h += "<label class=c><input type=checkbox id=";
    h += id;
    h += " name=";
    h += id;
    h += " value=1";
    if (checked)
    {
        h += " checked";
    }
    h += ">";
    h += label;
    h += "</label>";
}

String uptimeText(uint32_t s)
{
    char t[40];
    snprintf(t, sizeof(t), "%lu d %02lu:%02lu:%02lu", (unsigned long)(s / 86400), (unsigned long)(s / 3600 % 24),
             (unsigned long)(s / 60 % 60), (unsigned long)(s % 60));
    return String(t);
}
} // namespace

String login(bool hasPassword, const String &err, const char *next)
{
    String h;
    h.reserve(1800);
    head(h, "Log in", nullptr, false);
    h += "<section><h2>Log in</h2>";
    error(h, err);
    if (!hasPassword)
    {
        h += "<p>No admin password is set yet: log in with an empty password and choose one.</p>";
    }
    h += "<form method=post action='/login'><input type=hidden name=next value='";
    appendEscaped(h, next);
    h += "'><label for=pw>Password</label><input type=password id=pw name=password autocomplete=current-password "
         "autofocus><button>Log in</button></form></section>";
    foot(h);
    return h;
}

// The format form of an unmounted storage (password page, System page),
// after an open paragraph: the restart-first advice closes it
static void formatForm(String &h)
{
    h += "If this device stored data before, restart it once first - a mount can fail for a passing reason, and "
         "formatting erases whatever is on the partition.</p><form method=post action='/system/format'>" FM;
    checkbox(h, "I understand: formatting erases everything stored on the partition", "confirm", false);
    h += "<button class=x>Format the storage</button></form></section>";
}

String password(bool hasPassword, const String &err, bool apMode, const String &storage)
{
    String h;
    h.reserve(2400);
    head(h, "Password", "/system", hasPassword);
    if (storage.length())
    {
        // Not mounted: nothing but the password can be saved - format first
        h += "<section><h2>Storage</h2><p class=e>";
        appendEscaped(h, storage);
        h += "</p><p>Format it here first: until then settings, API keys and messages cannot be saved. ";
        formatForm(h);
    }
    h += "<section><h2>";
    h += hasPassword ? "Change the admin password" : "Set the admin password";
    h += "</h2>";
    error(h, err);
    if (!hasPassword)
    {
        h += storage.length() ? "<p>Then choose the password of the web interface.</p>"
                              : "<p>Choose the password of the web interface before anything else.</p>";
    }
    if (apMode)
    {
        h += "<p class=w>You are connected over the setup access point (open WiFi).</p>";
    }
    h += "<form method=post action='/password'>" FM ;
    if (hasPassword)
    {
        h += "<label for=cur>Current password</label><input type=password id=cur name=current "
             "autocomplete=current-password>";
    }
    h += "<label for=pw>New password (8-64 characters)</label><input type=password id=pw name=password "
         "autocomplete=new-password minlength=8 maxlength=64><label for=pw2>Repeat it</label><input type=password "
         "id=pw2 name=confirm autocomplete=new-password><button>Save</button></form></section>";
    foot(h);
    return h;
}

String status(const StatusView &v)
{
    String h;
    h.reserve(STATUS_PAGE);
    head(h, "Status", "/");
    if (v.bench)
    {
        h += "<section><p class=e>BENCH BUILD: trusts a throwaway signing key - never for production.</p></section>";
    }
    // Alarms first: what is wrong, what it means, what clears it
    if (v.alarmCount)
    {
        h += "<section><h2>Alarms</h2><table>";
        bool clearForm = false;
        for (size_t i = 0; i < v.alarmCount; i++)
        {
            const StatusView::Alarm &a = v.alarms[i];
            h += "<tr><td class=";
            h += a.cls;
            h += ">";
            appendEscaped(h, a.text);
            h += "<td>";
            if (a.href)
            {
                h += "<a href='";
                h += a.href; // a constant path
                h += "'>";
                h += a.action;
                h += "</a>";
            }
            clearForm = clearForm || a.clearable;
        }
        h += "</table>";
        if (clearForm)
        {
            h += "<form method=post action='/status/clear'>" FM "<button class=b2>Clear the storage alarms</button>"
                 "</form><p class=m>The storage alarms stay until they are cleared here or the gateway restarts "
                 "(the API's /status shows them too); clear them once the cause is understood.</p>";
        }
        h += "</section>";
    }
    h += "<section><h2>Gateway</h2><table class=kv>";
    row(h, "Firmware", "v" FIRMWARE_VERSION);
    if (v.firmwareState.length())
    {
        row(h, "Firmware update", v.firmwareState, "w");
    }
    row(h, "Uptime", uptimeText(v.uptimeS));
    row(h, "Last restart", v.resetReason);
    row(h, "Time", v.time);
    row(h, "Time source", v.timeSource, v.timeValid ? nullptr : "w");
    row(h, "Power source", v.power);
    char t[96];
    snprintf(t, sizeof(t), "%lu B free, largest block %lu B, lowest %lu B", (unsigned long)v.heapFree,
             (unsigned long)v.heapLargest, (unsigned long)v.heapMin);
    row(h, "Memory (8-bit heap)", String(t));
    row(h, "Instance id", v.storeInstance);
    row(h, "Recovery access point", v.recoveryAp.length() ? v.recoveryAp : String("not running"),
        v.recoveryAp.length() ? "w" : nullptr);
    if (v.configNote.length())
    {
        row(h, "Settings", v.configNote, "w");
    }
    h += "</table></section><section><h2>Modem</h2><table class=kv>";
    row(h, "State", v.modemState, v.modemOk ? "ok" : "w");
    if (v.modemError.length())
    {
        row(h, "Last error", v.modemError, "e");
    }
    row(h, "SIM", v.modemSim);
    row(h, "Network", v.modemNetwork);
    row(h, "Signal", v.modemSignal);
    row(h, "Message storage", v.modemStorage);
    if (v.modemInfo.length())
    {
        row(h, "Modem", v.modemInfo);
    }
    h += "</table></section><section><h2>Message store</h2><table class=kv>";
    row(h, "State", v.storeState, v.storeOk ? "ok" : "e");
    row(h, "Received (in/)", v.storeIn);
    row(h, "Sent (out/)", v.storeOut);
    row(h, "Queues", v.storeQueues);
    row(h, "Partition", v.storage, v.storageOk ? nullptr : "e");
    row(h, "Flash writes", v.storeWrites);
    h += "</table><p><a href='/msg/in'>Received messages</a> - <a href='/msg/out'>Sent messages</a></p></section>"
         "<section><h2>REST API</h2><table class=kv>";
    row(h, "Keys", v.apiKeys);
    row(h, "Requests", v.apiRequests);
    row(h, "Refused", v.apiRefused);
    row(h, "Unavailable (503)", v.apiUnavailable);
    row(h, "Parts sent", v.apiCost, v.limitsFrozen ? "w" : nullptr);
    h += "</table></section><section><h2>Notifications</h2><table class=kv>";
    row(h, "Webhook", v.webhook, v.webhookOk ? nullptr : "w");
    row(h, "E-mail", v.smtp, v.smtpOk ? nullptr : "w");
    h += "</table></section><section><h2>Network</h2><table class=kv>";
    row(h, "Uplink", v.uplink);
    if (v.ethLink)
    {
        snprintf(t, sizeof(t), "link up, %d Mb/s, %s", v.ethSpeed, v.ethStatic ? "static" : "DHCP");
        row(h, "Ethernet", String(t), "ok");
    }
    else
    {
        row(h, "Ethernet", "no link", "w");
    }
    if (v.ethIp.length())
    {
        row(h, "Ethernet IP", v.ethIp);
        row(h, "Gateway", v.ethGateway);
    }
    row(h, "WiFi", v.wifi);
    if (v.ap.length())
    {
        row(h, "Access point", v.ap, "w");
    }
    row(h, "LoRa radio", v.lora);
    h += "</table></section>";
    foot(h);
    return h;
}

namespace
{
String timeText(uint32_t epoch)
{
    if (!epoch)
    {
        return "-";
    }
    const time_t t = (time_t)epoch;
    struct tm tm;
    gmtime_r(&t, &tm);
    char b[32];
    strftime(b, sizeof(b), "%Y-%m-%d %H:%M UTC", &tm);
    return String(b);
}

String limitText(uint32_t v)
{
    return v ? String((unsigned long)v) : String("none");
}

void numberInput(String &h, const char *label, const char *id, uint32_t value)
{
    char t[12];
    snprintf(t, sizeof(t), "%lu", (unsigned long)value);
    input(h, label, id, "number", t, "min=0 max=1000000");
}
} // namespace

String keys(const KeysView &v, const String &err)
{
    String h;
    h.reserve(KEYS_PAGE);
    head(h, "API", "/keys");
    error(h, err);
    h += "<section><h2>API keys</h2><p class=m>At most 4 keys. A token is shown once, when the key is created; "
         "the gateway keeps only its SHA-256. Send it as <code>Authorization: Bearer &lt;token&gt;</code>. Scopes: "
         "send (POST /sms, cancel), read (status, messages, inbox, ack), admin (all). The API is plain HTTP: use it "
         "only in an isolated network or behind a TLS reverse proxy (docs/api.md).</p>";
    size_t used = 0;
    for (size_t i = 0; i < Api::MAX_KEYS; i++)
    {
        const Api::Key &k = v.cfg.keys[i];
        if (!k.used())
        {
            continue;
        }
        used++;
        char sc[24];
        Api::scopeText(k.scopes, sc, sizeof(sc));
        char t[64];
        snprintf(t, sizeof(t), "key_id %u", (unsigned)i);
        h += "<h3>";
        appendEscaped(h, k.name);
        h += "</h3><table class=kv>";
        row(h, "Id", String(t));
        row(h, "Scopes", String(sc));
        row(h, "Created", timeText(k.createdAt));
        row(h, "Last used", timeText(k.lastUsed));
        row(h, "Own limits (parts)", "hour " + limitText(k.hourLimit) + ", day " + limitText(k.dayLimit));
        h += "</table>";
        char hid[96];
        snprintf(hid, sizeof(hid), "<input type=hidden name=slot value=%u><input type=hidden name=uid value=%lu>",
                 (unsigned)i, (unsigned long)k.uid);
        h += "<form method=post action='/keys/limits' class=i>" FM ;
        h += hid;
        numberInput(h, "Parts per hour (0 = only the global limit)", "hour", k.hourLimit);
        numberInput(h, "Parts per day", "day", k.dayLimit);
        h += "<button class=b2>Save the limits</button></form><form method=post action='/keys/revoke' class=i>" FM ;
        h += hid;
        h += "<button class=x>Revoke</button></form>";
    }
    if (!used)
    {
        h += "<p>No keys yet - the API refuses every request but GET /api/v1/healthz.</p>";
    }
    if (used < Api::MAX_KEYS)
    {
        h += "<h3>New key</h3><form method=post action='/keys/create'>" FM ;
        input(h, "Name (1-24 characters)", "name", "text", "", "maxlength=24 required");
        checkbox(h, "send", "send", true);
        checkbox(h, "read", "read", true);
        checkbox(h, "admin", "admin", false);
        numberInput(h, "Parts per hour (0 = only the global limit)", "hour", 0);
        numberInput(h, "Parts per day", "day", 0);
        h += "<button>Create the key</button></form>";
    }
    h += "<p class=m>Messages sent from the Send test SMS page count as key \"web\" (key_id null in the API) and "
         "only under the global limits (Cost protection).</p></section>";
    foot(h);
    return h;
}

String cost(const KeysView &v, const String &err)
{
    String h;
    h.reserve(COST_PAGE);
    head(h, "Cost protection", "/cost");
    error(h, err);
    h += "<section><h2>Cost protection</h2><p class=m>Destinations are refused unless they start with an "
         "allowed prefix. Under +420 only ordinary numbers pass: 9 digits starting 2-5 (geographic) or 6-7 (mobile), "
         "except 700 (personal numbers, forwarded wherever the holder chooses); every other number (700, 0xx, 1xx, "
         "8xx, 9xx - personal, premium, special rate, VoIP, private networks - and short or incomplete numbers) is "
         "refused unless an exception allows it.</p><p class=w>Any other prefix you allow "
         "gets only the length check: there is NO premium protection under it.</p><p class=m>Limits count message "
         "parts (sent or with an unknown outcome this hour / day, plus those still queued); 0 = no limit. Without a "
         "valid clock the counters do not roll over: the limits stay frozen until the time is valid.</p>";
    char list[160];
    Api::listText(v.cfg.cost.prefixes, list, sizeof(list));
    h += "<form method=post action='/cost'>" FM ;
    input(h, "Allowed prefixes (comma separated, + and digits)", "prefixes", "text", list, "maxlength=120");
    Api::listText(v.cfg.cost.exceptions, list, sizeof(list));
    input(h, "Explicit exceptions: premium / short numbers or ranges allowed", "exceptions", "text", list,
          "maxlength=150");
    numberInput(h, "Global parts per hour", "hour", v.cfg.cost.globalHour);
    numberInput(h, "Global parts per day", "day", v.cfg.cost.globalDay);
    h += "<button>Save</button></form>";
    char t[96];
    snprintf(t, sizeof(t), "%lu this hour, %lu today%s", (unsigned long)v.partsHour, (unsigned long)v.partsDay,
             v.timeValid ? "" : " (no valid clock: counted since the clock was last valid)");
    h += "<table class=kv>";
    row(h, "Parts sent", String(t));
    h += "</table></section>";
    foot(h);
    return h;
}

String tokenHtml(const char *token, int slot)
{
    String h;
    char t[48];
    snprintf(t, sizeof(t), "<p>Key id (key_id): %d</p>", slot);
    h += t;
    h += "<p class=w>The token is shown only now - copy it into the client's configuration:</p><p><code>";
    appendEscaped(h, token);
    h += "</code></p><p><a class=b href='/keys'>Back to the API keys</a></p>";
    return h;
}

String network(const NetworkView &v, const String &err)
{
    const ConfigCodec::Settings &s = v.s;
    String h;
    h.reserve(NETWORK_PAGE);
    head(h, "Network", "/network");
    error(h, err);
    if (v.apMode)
    {
        h += "<section><p class=w>Connected over the setup access point. Plug in Ethernet (DHCP by default) or "
             "configure WiFi - the access point then stops.</p></section>";
    }
    h += "<section><h2>Ethernet</h2><form method=post action='/network'>" FM "<input type=hidden name=section "
         "value=ethernet><label for=mode>Addressing</label><select id=mode name=mode><option value=dhcp";
    if (!s.ethStatic)
    {
        h += " selected";
    }
    h += ">DHCP</option><option value=static";
    if (s.ethStatic)
    {
        h += " selected";
    }
    h += ">Static</option></select><div data-if='mode=static'><div class=g>";
    input(h, "IP address", "ip", "text", s.ethIp);
    input(h, "Subnet mask", "mask", "text", s.ethMask);
    input(h, "Gateway", "gw", "text", s.ethGateway);
    input(h, "DNS 1 (empty = gateway)", "dns1", "text", s.ethDns1);
    input(h, "DNS 2 (optional)", "dns2", "text", s.ethDns2);
    h += "</div></div><button>Save and restart</button></form></section>";

    h += "<section><h2>WiFi station</h2><p class=m>Off by default: the driver takes ~21 kB of RAM. The open setup "
         "access point can start only on a device without an admin password (a new one, or after reset-password "
         "on the serial console), after about 10 s without an Ethernet link and without a connected WiFi station - "
         "a configured WiFi network that is not connected does not stop it. Once running it stays up (also after "
         "the password is set) until a link or a station has held for about 5 s.</p><form method=post action='/network'>" FM 
         "<input type=hidden name=section value=wifi>";
    checkbox(h, "Use WiFi", "wifi", s.wifiEnabled);
    h += "<div data-if='wifi'>";
    input(h, "Network name (SSID)", "ssid", "text", s.wifiSsid, "maxlength=32");
    input(h, v.hasWifiPassword ? "Password (empty = keep the stored one)" : "Password (empty = open network)",
          "pass", "password", "", "maxlength=64 autocomplete=new-password");
    h += "</div><button>Save and restart</button></form></section>";

    h += "<section><h2>LTE modem</h2><p class=m>The APN and the PIN apply at the next start of the modem; "
         "switching the modem on or off applies at once.</p>";
    if (v.pinRejected)
    {
        h += "<p class=e>The SIM refused the stored PIN - it is not sent again until you enter a new one.</p>";
    }
    h += "<form method=post action='/network'>" FM "<input type=hidden name=section value=lte>";
    checkbox(h, "Modem enabled", "modem", s.modemEnabled);
    input(h, "APN (empty = from the network)", "apn", "text", s.lteApn, "maxlength=63");
    input(h, v.hasPin ? "SIM PIN (empty = keep the stored one)" : "SIM PIN (empty = none)", "pin", "password", "",
          "maxlength=8 inputmode=numeric autocomplete=off");
    if (v.hasPin)
    {
        checkbox(h, "Remove the stored PIN", "clearpin", false);
    }
    h += "<button>Save</button></form></section>";
    foot(h);
    return h;
}

String system(const SystemView &v, const String &err)
{
    String h;
    h.reserve(SYSTEM_PAGE);
    head(h, "System", "/system");
    error(h, err);
    if (!v.storageMounted)
    {
        h += "<section><h2>Storage</h2><p class=e>";
        appendEscaped(h, v.storage);
        h += "</p><p>";
        formatForm(h);
    }
    h += "<section><h2>Time zone</h2><form method=post action='/system/timezone'>" FM "<select name=tz>";
    for (size_t i = 0; i < TimeZones::COUNT; i++)
    {
        h += "<option";
        if (v.timezone == TimeZones::ZONES[i].name)
        {
            h += " selected";
        }
        h += ">";
        h += TimeZones::ZONES[i].name; // constant list, no markup characters
        h += "</option>";
    }
    h += "</select><button>Save</button></form></section>"
         "<section><h2>Admin password</h2><a class=b href='/password'>Change the password</a></section>"
         "<section><h2>Recovery access point</h2><p class=m>When switched on, the gateway opens a WPA2 WiFi "
         "network for 5 minutes after every start (longer while a device is connected, at most 30 minutes), so "
         "a wrong network setting can be fixed after a power cycle. The REST API is never served there. "
         "Switched off, a wrong static address is reset over the serial console (reset-network).</p>"
         "<p class=m>The access point uses 10.217.88.0/24: the LAN must not use that subnet (the API refuses "
         "every client from it).</p>"
         "<table class=kv>";
    row(h, "Network name", v.apName);
    row(h, "Passphrase", v.apPassphrase.length() ? v.apPassphrase : String("(not available)"));
    h += "</table><form method=post action='/system/recovery/passphrase' class=i>" FM "<button class=b2>Generate a new "
         "passphrase</button></form>";
    h += "<form method=post action='/system/recovery'>" FM ;
    checkbox(h, "Recovery access point after boot", "recovery", v.recoveryAp);
    h += "<button>Save and restart</button></form></section>"
         "<section><h2>Restart</h2><form method=post action='/system/restart'>" FM "<button class=x>Restart the "
         "gateway</button></form></section>";
    foot(h);
    return h;
}

String firmware(const FirmwareView &v)
{
    String h;
    h.reserve(FIRMWARE_PAGE);
    head(h, "Firmware", "/firmware");
    if (v.bench)
    {
        h += "<section><p class=e>BENCH BUILD: trusts a throwaway signing key - never for production.</p></section>";
    }
    h += "<section><h2>Running firmware</h2><table class=kv>";
    row(h, "Version", "v" FIRMWARE_VERSION);
    row(h, "Installed", v.runningSig);
    row(h, "Signing keys", v.keys);
    if (v.validating)
    {
        String t = v.validateFailed ? String("marking it valid failed - the next restart rolls back")
                                    : "being validated, " + String(v.validateLeftS) +
                                          " s left (a reset or power cut before that rolls back; a restart you "
                                          "ask for waits, at most 3 minutes)";
        row(h, "Validation", t, "w");
    }
    if (v.lastText.length())
    {
        row(h, "Last install", v.lastText);
    }
    h += "</table></section>";
    if (v.waiting)
    {
        h += "<section><h2>Waiting for confirmation</h2><p class=w>";
        appendEscaped(h, v.waitingText);
        h += " - ";
        h += String(v.waitingLeftS);
        h += " s left.</p>";
        if (v.waitingMine)
        {
            h += confirmForm(v.waitingDigest.c_str());
        }
        else
        {
            h += "<p class=m>Only the login session that uploaded it can confirm it.</p>";
        }
        h += "</section>";
    }
    h += "<section><h2>Upload</h2><p class=m>A signed image is installed at once; an unsigned image (or one "
         "signed with an unknown key, or an older signed version) needs your confirmation";
    h += v.signedOnly ? " - but \"Signed images only\" is on: unsigned images and unknown keys are refused (an "
                        "older signed version still asks for your confirmation)."
                      : ".";
    h += " The gateway restarts after the installation and keeps the new firmware after 120 s of normal "
         "operation; a reset before that rolls back to the previous one. A restart you ask for in that time "
         "waits for the validation, at most 3 minutes from the first request - a firmware not validated by then "
         "is rolled back by that restart. No new upload is taken until the validation is done.</p>";
    if (v.uploadBusy)
    {
        h += "<p class=w>An upload is running.</p>";
    }
    // The token in the query string: the upload's data is handled before
    // the body's fields (WebServer.cpp, handleUploadChunk)
    h += "<form method=post action='/firmware?ft=" FT "' enctype='multipart/form-data'><input type=file name=firmware "
         "accept='.bin' required><br><button>Upload and install</button></form></section>"
         "<section><h2>Signed images only</h2><form method=post action='/firmware/signed'>" FM ;
    checkbox(h, "Refuse unsigned images and images signed with an unknown key", "signedonly", v.signedOnly);
    h += "<button>Save</button></form></section>";
    foot(h);
    return h;
}

String notice(const String &title, const String &message, const String &back, uint16_t refreshS,
              const String &extraHtml)
{
    String h;
    h.reserve(1200 + message.length() + extraHtml.length());
    head(h, title.c_str(), nullptr);
    if (refreshS > 0)
    {
        // A meta refresh in the body works in every browser
        h += "<meta http-equiv=refresh content='";
        h += String(refreshS);
        h += ";url=";
        appendEscaped(h, back);
        h += "'>";
    }
    h += "<section><h2>";
    appendEscaped(h, title);
    h += "</h2><p>";
    appendEscaped(h, message);
    h += "</p>";
    h += extraHtml;
    h += "<p><a href='";
    appendEscaped(h, back);
    h += "'>Continue</a></p></section>";
    foot(h);
    return h;
}

String confirmForm(const char *digestHex)
{
    String h = "<form method=post action='/firmware/confirm'>" FM "<input type=hidden name=image value='";
    appendEscaped(h, digestHex);
    h += "'><button class=x>Install this image</button></form>";
    return h;
}

String logsHead(int level, unsigned refreshS)
{
    static const char *const LEVELS[] = {"error", "warning", "info", "debug", "verbose"};
    static const char *const LABELS[] = {"Errors", "Warnings and errors", "Info and above", "Debug and above", "All"};
    String h;
    h.reserve(1800);
    head(h, "Logs", "/logs");
    if (refreshS)
    {
        h += "<meta http-equiv=refresh content='";
        h += String(refreshS);
        h += "'>";
    }
    h += "<section><h2>Log</h2><form method=get action='/logs' class=i><select name=level>";
    for (int i = 4; i >= 0; i--)
    {
        h += "<option value=";
        h += LEVELS[i];
        if (i == level)
        {
            h += " selected";
        }
        h += ">";
        h += LABELS[i];
        h += "</option>";
    }
    h += "</select><select name=refresh><option value=0>No auto-refresh</option>";
    for (unsigned r : {10u, 30u, 60u})
    {
        h += "<option value=";
        h += String(r);
        if (r == refreshS)
        {
            h += " selected";
        }
        h += ">Refresh every ";
        h += String(r);
        h += " s</option>";
    }
    h += "</select><button class=b2>Show</button></form><form method=post action='/logs/clear' class=i>" FM
         "<button class=b2>Clear</button></form><p class=m>Newest first. Message texts are never logged; phone "
         "numbers only masked (+420******123; an alphanumeric sender as it is).</p>";
    return h;
}

String logEntry(const LogEntry &e)
{
    String h;
    h.reserve(64 + e.message.length());
    h += "<div class='log-entry log-";
    switch (e.level)
    {
    case LogLevel::ERROR:
        h += "error";
        break;
    case LogLevel::WARNING:
        h += "warning";
        break;
    case LogLevel::DEBUG:
        h += "debug";
        break;
    case LogLevel::VERBOSE:
        h += "verbose";
        break;
    default:
        h += "info";
        break;
    }
    h += "'>";
    appendEscaped(h, e.formattedTime);
    h += " [";
    h += e.getLevelString();
    h += "] ";
    appendEscaped(h, e.message);
    h += "</div>";
    return h;
}

String logsTail()
{
    String h;
    h += "</section>";
    foot(h);
    return h;
}
// --- notifications ---------------------------------------------------------------------------

namespace
{
String numText(uint32_t v)
{
    return String((unsigned long)v);
}

void channelStatus(String &h, const NotifyTask::ChannelView &c, bool smtp)
{
    h += "<table class=kv>";
    row(h, "State", c.state, strncmp(c.state, "retrying", 8) == 0 || strncmp(c.state, "invalid", 7) == 0 ? "w" : nullptr);
    if (c.verify[0])
    {
        String tr = String(c.transport) + ", verification: " + c.verify;
        row(h, "TLS", tr, strcmp(c.verify, "insecure") == 0 ? "e" : nullptr);
    }
    else
    {
        row(h, "TLS", String(c.transport) + " (no TLS)", "w");
    }
    row(h, "Backlog (events)", numText(c.backlog));
    char t[160];
    snprintf(t, sizeof(t), "%lu delivered, %lu failed attempts, %lu given up, %lu dropped (queue full)%s",
             (unsigned long)c.delivered, (unsigned long)c.failed, (unsigned long)c.givenUp, (unsigned long)c.dropped,
             smtp ? "" : "");
    row(h, "Since boot", String(t));
    if (smtp)
    {
        row(h, "Skipped (hourly limit)", numText(c.skipped));
    }
    if (c.lastStatus)
    {
        row(h, smtp ? "Last SMTP reply" : "Last HTTP status", numText((uint32_t)c.lastStatus));
    }
    if (c.lastError[0])
    {
        row(h, "Last error", c.lastError, "e");
    }
    row(h, "Last success", c.lastSuccess ? timeText(c.lastSuccess) : (c.lastSuccessUp ? String("yes (no clock)") : String("-")));
    if (c.test[0])
    {
        row(h, "Last test", c.test);
    }
    h += "</table>";
}

void select(String &h, const char *label, const char *id, const char *const *keys, const char *const *names,
            size_t n, const char *current)
{
    h += "<label for=";
    h += id;
    h += ">";
    h += label;
    h += "</label><select id=";
    h += id;
    h += " name=";
    h += id;
    h += ">";
    for (size_t i = 0; i < n; i++)
    {
        h += "<option value=";
        h += keys[i];
        if (!strcmp(keys[i], current))
        {
            h += " selected";
        }
        h += ">";
        h += names[i];
        h += "</option>";
    }
    h += "</select>";
}

// The TLS verification of a channel: the mode, the fingerprint, the CA
void tlsFields(String &h, const char *prefix, const Notify::TlsSettings &t)
{
    static const char *const K[] = {"bundle", "ca", "pin", "insecure"};
    static const char *const N[] = {"Certificate bundle (public CAs, host name checked) - default",
                                    "Own CA (uploaded below, host name checked)",
                                    "Certificate fingerprint (SHA-256 of the server certificate)",
                                    "INSECURE - no verification at all"};
    char id[12];
    snprintf(id, sizeof(id), "%stv", prefix);
    select(h, "TLS verification", id, K, N, 4, Notify::tlsVerifyKey((Notify::TlsVerify)t.verify));
    char fp[3 * Notify::FINGERPRINT_BYTES] = "";
    if (t.pinSet)
    {
        for (size_t i = 0; i < Notify::FINGERPRINT_BYTES; i++)
        {
            snprintf(fp + 3 * i, 4, i + 1 < Notify::FINGERPRINT_BYTES ? "%02X:" : "%02X", t.pin[i]);
        }
    }
    snprintf(id, sizeof(id), "%spin", prefix);
    input(h,
          "Fingerprint (SHA-256 over the certificate's DER: <code>openssl x509 -noout -fingerprint -sha256</code>; "
          "with or without colons)",
          id, "text", fp, "maxlength=120 autocomplete=off");
    if (t.verify == (uint8_t)Notify::TlsVerify::Insecure)
    {
        h += "<p class=e><b>INSECURE:</b> the server is not verified - anyone on the network path can read and "
             "change what is sent. Use the bundle, an own CA or a fingerprint.</p>";
    }
}

// The CA upload of a channel (its own form: up to 4 kB of PEM)
void caForm(String &h, uint8_t ch, const Notify::TlsSettings &t)
{
    h += "<form method=post action='/notify/ca'>" FM "<input type=hidden name=ch value=";
    h += ch ? "1" : "0";
    h += "><label for=ca";
    h += ch ? "1" : "0";
    h += ">Own CA certificate (PEM, a root and at most one intermediate, at most 4096 bytes; ";
    if (t.caLen)
    {
        h += String((unsigned)t.caLen);
        h += " bytes stored";
    }
    else
    {
        h += "none stored";
    }
    h += ")</label><textarea id=ca";
    h += ch ? "1" : "0";
    h += " name=pem rows=4 maxlength=4096 placeholder='-----BEGIN CERTIFICATE-----'></textarea><button "
         "class=b2>Upload the CA</button>";
    if (t.caLen)
    {
        h += "<button class=b2 name=clear value=1>Remove the CA</button>";
    }
    h += "</form>";
}

void eventBoxes(String &h, const char *prefix, uint8_t events)
{
    char id[16];
    snprintf(id, sizeof(id), "%sr", prefix);
    checkbox(h, "sms.received", id, events & Notify::F_RECEIVED);
    snprintf(id, sizeof(id), "%ss", prefix);
    checkbox(h, "sms.status", id, events & Notify::F_STATUS);
    snprintf(id, sizeof(id), "%sy", prefix);
    checkbox(h, "system (modem.down / up, sim.error, storage.full, storage.modem_full, queue.full)", id,
             events & Notify::F_SYSTEM);
}
} // namespace

String notify(const NotifyView &v, const String &err)
{
    String h;
    h.reserve(NOTIFY_PAGE);
    head(h, "Notifications", "/notify");
    error(h, err);
    const Notify::Config &c = v.cfg;
    char t[24];
    h += "<section><h2>Webhook</h2><p class=m>Events are POSTed as JSON (at most 20 per request) with "
         "<code>X-Timestamp</code> and <code>X-Signature</code> = HMAC-SHA256(secret, timestamp + \".\" + body); "
         "delivery is at least once - deduplicate by <code>event_id</code> (docs/api.md). An <code>https://</code> "
         "URL is verified as chosen below; the bundle and own-CA modes wait for a valid clock (NTP). No redirects "
         "are followed.</p>";
    channelStatus(h, v.st.ch[0], false);
    h += "<form method=post action='/notify/webhook'>" FM ;
    checkbox(h, "Enabled", "en", c.whEnabled);
    input(h, "URL (http:// or https://host[:port]/path)", "url", "text", c.url, "maxlength=160");
    if (!strncmp(c.url, "http://", 7) && c.url[0])
    {
        h += "<p class=w>Plain HTTP: the events (SMS texts) travel unencrypted - only in an isolated network.</p>";
    }
    if (!strncmp(c.url, "http://", 7))
    {
        for (const auto &x : c.headers)
        {
            if (x.name[0] && Notify::credentialHeader(x.name))
            {
                h += "<p class=e>The header <b>";
                appendEscaped(h, x.name);
                h += "</b> carries a credential and goes UNENCRYPTED over http:// - anyone on the network path can "
                     "read and reuse it. Use https://, or remove the header.</p>";
            }
        }
    }
    tlsFields(h, "w", c.whTls);
    h += "<p class=m>Extra request headers (e.g. <code>Authorization</code>), at most 4 and 256 bytes; a value is "
         "never shown again - leave it empty to keep it (only for the same name and the same receiver: after a "
         "change of the name or of the URL's scheme, host or port it must be entered again), empty the name to "
         "remove the header.</p>";
    for (size_t i = 0; i < Notify::HEADERS_MAX; i++)
    {
        char id[8], lbl[48];
        snprintf(id, sizeof(id), "hn%u", (unsigned)i);
        snprintf(lbl, sizeof(lbl), "Header %u name", (unsigned)(i + 1));
        input(h, lbl, id, "text", c.headers[i].name, "maxlength=32 autocomplete=off");
        snprintf(id, sizeof(id), "hv%u", (unsigned)i);
        h += "<label for=";
        h += id;
        h += ">Header ";
        h += String((unsigned)(i + 1));
        h += " value (";
        h += c.headers[i].value[0] ? "set - leave empty to keep it" : "not set";
        h += ")</label><input type=password id=";
        h += id;
        h += " name=";
        h += id;
        h += " autocomplete=off maxlength=128>";
    }
    eventBoxes(h, "w", c.whEvents);
    snprintf(t, sizeof(t), "%u", (unsigned)c.heartbeatMin);
    input(h, "Heartbeat every N minutes (0 = off)", "hb", "number", t, "min=0 max=1440");
    h += "<label for=sec>Secret (";
    h += c.secret[0] ? "set - leave empty to keep it" : "not set";
    h += "; 16-64 characters)</label><input type=password id=sec name=secret autocomplete=off maxlength=64>";
    h += "<button>Save</button></form><form method=post action='/notify/secret' class=i>" FM "<button class=b2>Generate a "
         "new secret</button></form><form method=post action='/notify/test' class=i>" FM "<input type=hidden name=ch "
         "value=0><button class=b2>Send a test event</button></form>";
    caForm(h, 0, c.whTls);
    h += "</section>";

    h += "<section><h2>E-mail</h2><p class=m>SMTP with STARTTLS (587, the default) or SMTPS (465), or plain SMTP to "
         "an internal relay. STARTTLS is required when chosen: a server that does not offer it is a failure, never "
         "a plain session. One mail per event, at most the hourly limit (more are skipped and counted).</p>";
    channelStatus(h, v.st.ch[1], true);
    h += "<form method=post action='/notify/smtp'>" FM ;
    checkbox(h, "Enabled", "en", c.smtpEnabled);
    input(h, "SMTP server (host name or IP; the name is checked against the certificate)", "host", "text", c.host,
          "maxlength=63");
    snprintf(t, sizeof(t), "%u", (unsigned)c.port);
    input(h, "Port", "port", "number", t, "min=1 max=65535");
    {
        static const char *const K[] = {"starttls", "smtps", "plain"};
        static const char *const N[] = {"STARTTLS (587)", "SMTPS - TLS from the start (465)",
                                        "Plain SMTP - no encryption"};
        select(h, "Security", "sec", K, N, 3, Notify::smtpSecurityKey((Notify::SmtpSecurity)c.smtpSec));
    }
    if (c.smtpSec == (uint8_t)Notify::SmtpSecurity::Plain)
    {
        h += "<p class=w>Plain SMTP: the mails (SMS texts) travel unencrypted - only to a relay in a trusted "
             "network.</p>";
    }
    tlsFields(h, "m", c.smtpTls);
    input(h, "EHLO name (this gateway's host name)", "ehlo", "text", c.ehlo, "maxlength=63");
    input(h, "From address", "from", "text", c.from, "maxlength=96");
    char list[4 * (Notify::ADDR_MAX + 2) + 1] = "";
    for (const auto &r : c.rcpt)
    {
        if (r[0])
        {
            if (list[0])
            {
                strcat(list, ", ");
            }
            strcat(list, r);
        }
    }
    input(h, "Recipients (at most 4, comma separated)", "to", "text", list, "maxlength=400");
    input(h, "AUTH user name (empty = no AUTH)", "user", "text", c.user, "maxlength=64 autocomplete=off");
    h += "<label for=pw>AUTH password (";
    h += c.pass[0] ? "set - leave empty to keep it" : "not set";
    h += ")</label><input type=password id=pw name=pass autocomplete=new-password maxlength=64>";
    checkbox(h, "Clear the password", "clr", false);
    checkbox(h, "Allow AUTH without TLS (plain SMTP: the password is readable on the network)", "ap", c.authPlain);
    if (c.smtpSec == (uint8_t)Notify::SmtpSecurity::Plain && (c.user[0] || c.pass[0]))
    {
        h += "<p class=e>The password is sent UNENCRYPTED to the relay (plain SMTP without TLS). Use it only to "
             "a relay in a trusted network, with an account used for nothing else - or choose STARTTLS.</p>";
    }
    eventBoxes(h, "m", c.smtpEvents);
    input(h, "Subject ({event} {from} {id} {gateway}; empty = the default)", "subj", "text", c.subject,
          "maxlength=96 placeholder='[SMS gateway] {event} {from}'");
    snprintf(t, sizeof(t), "%u", (unsigned)c.ratePerHour);
    input(h, "Mails per hour at most (0 = no limit)", "rate", "number", t, "min=0 max=1000");
    checkbox(h, "Include the SMS text", "txt", c.includeText);
    checkbox(h, "The sender's full number (else masked)", "full", c.fullNumber);
    h += "<button>Save</button></form><form method=post action='/notify/test' class=i>" FM "<input type=hidden name=ch "
         "value=1><button class=b2>Send a test e-mail</button></form>";
    caForm(h, 1, c.smtpTls);
    h += "</section>";
    char st[128];
    snprintf(st, sizeof(st), "Task stack never used: %lu B; connection heap cost seen: %lu B; held passes: %lu",
             (unsigned long)v.st.stackFree, (unsigned long)v.st.connCost, (unsigned long)v.st.heapHolds);
    h += "<p class=m>";
    h += st;
    h += "</p>";
    foot(h);
    return h;
}

String secretHtml(const char *secret)
{
    String h;
    h += "<p>The new webhook secret - shown this once; configure it at the receiver now:</p><pre>";
    appendEscaped(h, secret);
    h += "</pre>";
    return h;
}
// --- messages, send ----------------------------------------------------------------------------

String msgHead(const char *tab)
{
    String h;
    h.reserve(1400);
    head(h, "Messages", "/msg/in");
    h += "<p class=tabs><a href='/msg/in'";
    if (strcmp(tab, "in") == 0)
    {
        h += " class=on";
    }
    h += ">Received</a><a href='/msg/out'";
    if (strcmp(tab, "out") == 0)
    {
        h += " class=on";
    }
    h += ">Sent and queued</a><a href='/send'>Send test SMS</a></p>";
    return h;
}

String msgFoot()
{
    String h;
    h.reserve(160);
    foot(h);
    return h;
}

String send(const SendView &v, const String &err)
{
    String h;
    h.reserve(SEND_PAGE + HtmlEscape::escapedLength(v.text));
    head(h, "Send test SMS", "/send");
    h += "<section><h2>Send a test SMS</h2><p class=m>The message takes the path of <code>POST /api/v1/sms</code>: "
         "the same validation, the cost protection (allowed prefixes, exceptions, the global limits) and the queue. "
         "It is recorded with key \"web\" (key_id null in the API) and ref \"web\". A second submit of this form is "
         "not a second message (Idempotency-Key).</p>";
    if (v.bench)
    {
        h += "<p class=w>Bench build: only the bench's allow-listed numbers are sent to.</p>";
    }
    if (!v.timeValid)
    {
        h += "<p class=w>No valid clock: the hourly / daily limits are frozen until the time is valid.</p>";
    }
    error(h, err);
    h += "<form method=post action='/send'>" FM "<input type=hidden name=nonce value='";
    appendEscaped(h, v.nonce); // 16 hex digits (WebForms::validNonce), escaped all the same
    h += "'>";
    input(h, "To (international, e.g. +420...)", "to", "text", v.to.c_str(),
          "maxlength=20 required inputmode=tel autocomplete=off");
    h += "<label for=text>Text</label><textarea id=text name=text rows=5 maxlength=3000 required>";
    appendEscaped(h, v.text);
    h += "</textarea><p class=m id=est>The gateway decides the parts (at most 10).</p><label for=enc>Encoding</label>"
         "<select id=enc name=encoding>";
    static const char *const ENC[] = {"auto", "gsm7", "ucs2"};
    static const char *const ENC_LABEL[] = {"auto (GSM-7 when possible)", "GSM-7", "UCS-2"};
    for (int i = 0; i < 3; i++)
    {
        h += "<option value=";
        h += ENC[i];
        if (v.encoding == ENC[i])
        {
            h += " selected";
        }
        h += ">";
        h += ENC_LABEL[i];
        h += "</option>";
    }
    h += "</select>";
    checkbox(h, "Ask for a delivery report", "report", v.report);
    h += "<button>Send</button></form></section>";
    foot(h);
    return h;
}
} // namespace Pages
