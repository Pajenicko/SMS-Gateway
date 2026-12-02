/**
 * SMS Gateway Pro
 *
 * ConfigCodec - the settings kept in /config.json: fixed-size fields (no
 * String fragmentation), the validation of every field and the JSON
 * encoding. Pure C++ over ArduinoJson (no Arduino), unit-tested natively in
 * test/test_config_codec.
 *
 * Not in this file: the admin password hash and the "SIM refused the PIN"
 * flag live in NVS (Storage/ConfigManager.h) - a damaged config.json must
 * neither open the web interface nor retry a refused PIN into a PUK lock.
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
#include <cstdio>
#include <cstring>

#include <ArduinoJson.h>

#include "../Data/TimeZones.h"

namespace ConfigCodec
{
constexpr size_t IP_LEN = 16;        // "255.255.255.255" + NUL
constexpr size_t SSID_LEN = 33;      // 32 + NUL
constexpr size_t WIFI_PASS_LEN = 65; // 64 (hex PSK) + NUL
constexpr size_t TZ_LEN = 40;        // longest name of the list is 30
constexpr size_t APN_LEN = 64;       // 63 + NUL
constexpr size_t PIN_LEN = 9;        // 4..8 digits + NUL

// Settings schema version written as "v" (a later firmware migrates by it)
constexpr int VERSION = 1;
// JSON document capacity: every string field at its longest fits
constexpr size_t JSON_CAPACITY = 1024;
// Largest file text accepted (a longer file is damaged)
constexpr size_t MAX_TEXT = 1024;

struct Settings
{
    // Ethernet (DHCP unless ethStatic)
    bool ethStatic = false;
    char ethIp[IP_LEN] = "";
    char ethMask[IP_LEN] = "";
    char ethGateway[IP_LEN] = "";
    char ethDns1[IP_LEN] = ""; // empty = the gateway
    char ethDns2[IP_LEN] = "";
    // WiFi station: off by default (switching the driver off returns ~21 kB)
    bool wifiEnabled = false;
    char wifiSsid[SSID_LEN] = "";
    char wifiPassword[WIFI_PASS_LEN] = "";
    // Time zone: a name of Data/TimeZones.h
    char timezone[TZ_LEN] = "Europe/Prague";
    // LTE modem (Modem/ModemTask.h): on by default; empty APN = the network's
    bool modemEnabled = true;
    char lteApn[APN_LEN] = "";
    char ltePin[PIN_LEN] = "";
    // Firmware uploads: refuse unsigned images and images of unknown keys
    bool signedOnly = false;
    // WPA2 recovery access point after every boot (only with an admin
    // password set, Network/UplinkPolicy.h); off by default
    bool recoveryAp = false;
};

// Copies with truncation; true when it fit
inline bool copy(char *dst, size_t cap, const char *src)
{
    if (!src)
    {
        src = "";
    }
    const size_t n = strlen(src);
    const size_t take = n < cap ? n : cap - 1;
    memcpy(dst, src, take);
    dst[take] = '\0';
    return n < cap;
}

// --- validation -------------------------------------------------------------------------

// Dotted IPv4 (four decimal parts 0..255, no leading '+', no spaces); value
// in host order (a.b.c.d = a << 24 | ...)
inline bool parseIPv4(const char *s, uint32_t &out)
{
    if (!s)
    {
        return false;
    }
    uint32_t v = 0;
    for (int part = 0; part < 4; part++)
    {
        if (*s < '0' || *s > '9')
        {
            return false;
        }
        uint32_t n = 0;
        int digits = 0;
        while (*s >= '0' && *s <= '9')
        {
            n = n * 10 + (uint32_t)(*s++ - '0');
            if (++digits > 3 || n > 255)
            {
                return false;
            }
        }
        v = v << 8 | n;
        if (part < 3 && *s++ != '.')
        {
            return false;
        }
    }
    if (*s != '\0')
    {
        return false;
    }
    out = v;
    return true;
}

// Contiguous mask, /1 .. /30
inline bool validNetmask(uint32_t m)
{
    const uint32_t inverted = ~m;
    return m != 0 && (inverted & (inverted + 1)) == 0 && inverted >= 3;
}

// A host address of a network (not 0.0.0.0, not loopback, not multicast /
// broadcast)
inline bool usableAddress(uint32_t a)
{
    return a != 0 && (a >> 24) != 127 && (a >> 24) < 224;
}

// nullptr = valid, else the reason. Empty dns1 = the gateway, empty dns2 = none
inline const char *checkEthernet(bool useStatic, const char *ip, const char *mask, const char *gateway,
                                 const char *dns1, const char *dns2)
{
    if (!useStatic)
    {
        return nullptr;
    }
    uint32_t a, m, g, d;
    if (!parseIPv4(ip, a) || !usableAddress(a))
    {
        return "Invalid IP address";
    }
    if (!parseIPv4(mask, m) || !validNetmask(m))
    {
        return "Invalid subnet mask";
    }
    if (!parseIPv4(gateway, g) || !usableAddress(g))
    {
        return "Invalid gateway";
    }
    if ((a & m) != (g & m))
    {
        return "The gateway is not in the subnet of the IP address";
    }
    if (a == g)
    {
        return "The IP address and the gateway must differ";
    }
    if ((a & ~m) == 0 || (a & ~m) == ~m)
    {
        return "The IP address is the network or broadcast address";
    }
    if (dns1 && *dns1 && (!parseIPv4(dns1, d) || !usableAddress(d)))
    {
        return "Invalid primary DNS";
    }
    if (dns2 && *dns2 && (!parseIPv4(dns2, d) || !usableAddress(d)))
    {
        return "Invalid secondary DNS";
    }
    return nullptr;
}

// SSID 1..32 bytes; password empty (open network), 8..63 printable ASCII
// characters, or 64 hex digits (a raw PSK)
inline const char *checkWifi(bool enabled, const char *ssid, const char *password)
{
    const size_t s = ssid ? strlen(ssid) : 0;
    const size_t p = password ? strlen(password) : 0;
    if (s > 32)
    {
        return "The network name has at most 32 bytes";
    }
    if (enabled && s == 0)
    {
        return "WiFi needs a network name";
    }
    if (p == 0)
    {
        return nullptr;
    }
    if (p == 64)
    {
        for (size_t i = 0; i < 64; i++)
        {
            const char c = password[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            {
                return "A 64-character password must be hexadecimal";
            }
        }
        return nullptr;
    }
    if (p < 8 || p > 63)
    {
        return "The WiFi password has 8 to 63 characters";
    }
    for (size_t i = 0; i < p; i++)
    {
        if ((unsigned char)password[i] < 0x20 || (unsigned char)password[i] > 0x7E)
        {
            return "The WiFi password must be printable ASCII";
        }
    }
    return nullptr;
}

// APN: letters, digits, '.', '-', '_' (it goes into an AT command), <= 63
inline const char *checkApn(const char *apn)
{
    const size_t n = apn ? strlen(apn) : 0;
    if (n >= APN_LEN)
    {
        return "The APN has at most 63 characters";
    }
    for (size_t i = 0; i < n; i++)
    {
        const char c = apn[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' ||
              c == '_'))
        {
            return "The APN may contain letters, digits, '.', '-' and '_' only";
        }
    }
    return nullptr;
}

// SIM PIN: empty or 4..8 digits
inline const char *checkPin(const char *pin)
{
    const size_t n = pin ? strlen(pin) : 0;
    if (n == 0)
    {
        return nullptr;
    }
    if (n < 4 || n >= PIN_LEN)
    {
        return "The SIM PIN has 4 to 8 digits";
    }
    for (size_t i = 0; i < n; i++)
    {
        if (pin[i] < '0' || pin[i] > '9')
        {
            return "The SIM PIN has 4 to 8 digits";
        }
    }
    return nullptr;
}

inline const char *checkTimezone(const char *name)
{
    return TimeZones::find(name) >= 0 ? nullptr : "Unknown time zone";
}

// Every field; nullptr = the settings can be saved
inline const char *check(const Settings &s)
{
    const char *e = checkEthernet(s.ethStatic, s.ethIp, s.ethMask, s.ethGateway, s.ethDns1, s.ethDns2);
    if (!e)
    {
        e = checkWifi(s.wifiEnabled, s.wifiSsid, s.wifiPassword);
    }
    if (!e)
    {
        e = checkTimezone(s.timezone);
    }
    if (!e)
    {
        e = checkApn(s.lteApn);
    }
    if (!e)
    {
        e = checkPin(s.ltePin);
    }
    return e;
}

// --- JSON ---------------------------------------------------------------------------------

enum class Decode : uint8_t
{
    Ok,       // every stored field taken
    Repaired, // valid JSON, but some fields were invalid and fell back to defaults (listed in why)
    Corrupt,  // not a settings object: nothing taken (the file is damaged)
    NoMemory, // the document could not be allocated: nothing taken, the file is fine
};

namespace detail
{
// A string field: absent keeps the default, present must fit and pass check
template <class Check>
inline bool takeString(JsonObjectConst o, const char *key, char *dst, size_t cap, Check check)
{
    JsonVariantConst v = o[key];
    if (v.isNull())
    {
        return true;
    }
    if (!v.is<const char *>())
    {
        return false;
    }
    const char *text = v.as<const char *>();
    if (strlen(text) >= cap || !check(text))
    {
        return false;
    }
    copy(dst, cap, text);
    return true;
}

inline bool takeBool(JsonObjectConst o, const char *key, bool &dst)
{
    JsonVariantConst v = o[key];
    if (v.isNull())
    {
        return true;
    }
    if (!v.is<bool>())
    {
        return false;
    }
    dst = v.as<bool>();
    return true;
}

inline void note(char *why, size_t cap, const char *field)
{
    if (!why || cap == 0)
    {
        return;
    }
    const size_t used = strlen(why);
    snprintf(why + used, cap - used, "%s%s", used ? ", " : "", field);
}
} // namespace detail

// text (len bytes, need not be terminated) -> out. Starts from the defaults;
// a field that is invalid on its own keeps its default and is named in why
// (Repaired). version (optional) gets the file's "v" (0 = none): a file of
// a newer firmware is read as far as its fields are known (the caller
// logs it). Cross-field rules: a static Ethernet setup that does not
// check out as a whole falls back to DHCP, WiFi enabled without an SSID is
// switched off
inline Decode decode(const char *text, size_t len, Settings &out, char *why, size_t whyCap, int *version = nullptr)
{
    if (why && whyCap)
    {
        why[0] = '\0';
    }
    if (version)
    {
        *version = 0;
    }
    out = Settings();
    if (!text || len == 0 || len > MAX_TEXT)
    {
        return Decode::Corrupt;
    }
    DynamicJsonDocument doc(JSON_CAPACITY);
    if (doc.capacity() == 0)
    {
        return Decode::NoMemory;
    }
    const DeserializationError err = deserializeJson(doc, text, len);
    if (err == DeserializationError::NoMemory)
    {
        return Decode::Corrupt; // more fields or longer texts than any valid file has
    }
    if (err || !doc.is<JsonObjectConst>())
    {
        return Decode::Corrupt;
    }
    JsonObjectConst o = doc.as<JsonObjectConst>();
    bool repaired = false;
    {
        JsonVariantConst v = o["v"];
        if (!v.isNull() && (!v.is<int>() || v.as<int>() < 1))
        {
            repaired = true;
            detail::note(why, whyCap, "v");
        }
        else if (version && !v.isNull())
        {
            *version = v.as<int>();
        }
    }
    auto any = [](const char *) { return true; };
    auto ip = [](const char *t) {
        uint32_t a;
        return *t == '\0' || parseIPv4(t, a);
    };
    struct Field
    {
        const char *key;
        bool ok;
    };
    const Field fields[] = {
        {"ethStatic", detail::takeBool(o, "ethStatic", out.ethStatic)},
        {"ethIp", detail::takeString(o, "ethIp", out.ethIp, IP_LEN, ip)},
        {"ethMask", detail::takeString(o, "ethMask", out.ethMask, IP_LEN, ip)},
        {"ethGateway", detail::takeString(o, "ethGateway", out.ethGateway, IP_LEN, ip)},
        {"ethDns1", detail::takeString(o, "ethDns1", out.ethDns1, IP_LEN, ip)},
        {"ethDns2", detail::takeString(o, "ethDns2", out.ethDns2, IP_LEN, ip)},
        {"wifiEnabled", detail::takeBool(o, "wifiEnabled", out.wifiEnabled)},
        {"wifiSsid", detail::takeString(o, "wifiSsid", out.wifiSsid, SSID_LEN, any)},
        {"wifiPassword", detail::takeString(o, "wifiPassword", out.wifiPassword, WIFI_PASS_LEN,
                                            [](const char *t) { return checkWifi(false, "", t) == nullptr; })},
        {"timezone", detail::takeString(o, "timezone", out.timezone, TZ_LEN,
                                        [](const char *t) { return checkTimezone(t) == nullptr; })},
        {"modemEnabled", detail::takeBool(o, "modemEnabled", out.modemEnabled)},
        {"lteApn", detail::takeString(o, "lteApn", out.lteApn, APN_LEN,
                                      [](const char *t) { return checkApn(t) == nullptr; })},
        {"ltePin", detail::takeString(o, "ltePin", out.ltePin, PIN_LEN,
                                      [](const char *t) { return checkPin(t) == nullptr; })},
        {"signedOnly", detail::takeBool(o, "signedOnly", out.signedOnly)},
        {"recoveryAp", detail::takeBool(o, "recoveryAp", out.recoveryAp)},
    };
    for (const Field &f : fields)
    {
        if (!f.ok)
        {
            repaired = true;
            detail::note(why, whyCap, f.key);
        }
    }
    if (out.ethStatic &&
        checkEthernet(true, out.ethIp, out.ethMask, out.ethGateway, out.ethDns1, out.ethDns2) != nullptr)
    {
        out.ethStatic = false; // addresses kept for the form, DHCP used
        repaired = true;
        detail::note(why, whyCap, "static Ethernet (DHCP used)");
    }
    if (out.wifiEnabled && out.wifiSsid[0] == '\0')
    {
        out.wifiEnabled = false;
        repaired = true;
        detail::note(why, whyCap, "wifiEnabled (no SSID)");
    }
    return repaired ? Decode::Repaired : Decode::Ok;
}

// s -> JSON text in buf; bytes written (without the NUL), 0 = does not fit
// or no memory
inline size_t encode(const Settings &s, char *buf, size_t cap)
{
    DynamicJsonDocument doc(JSON_CAPACITY);
    if (doc.capacity() == 0)
    {
        return 0;
    }
    doc["v"] = VERSION;
    doc["ethStatic"] = s.ethStatic;
    doc["ethIp"] = (const char *)s.ethIp;
    doc["ethMask"] = (const char *)s.ethMask;
    doc["ethGateway"] = (const char *)s.ethGateway;
    doc["ethDns1"] = (const char *)s.ethDns1;
    doc["ethDns2"] = (const char *)s.ethDns2;
    doc["wifiEnabled"] = s.wifiEnabled;
    doc["wifiSsid"] = (const char *)s.wifiSsid;
    doc["wifiPassword"] = (const char *)s.wifiPassword;
    doc["timezone"] = (const char *)s.timezone;
    doc["modemEnabled"] = s.modemEnabled;
    doc["lteApn"] = (const char *)s.lteApn;
    doc["ltePin"] = (const char *)s.ltePin;
    doc["signedOnly"] = s.signedOnly;
    doc["recoveryAp"] = s.recoveryAp;
    if (doc.overflowed())
    {
        return 0;
    }
    const size_t need = measureJson(doc);
    if (need + 1 > cap)
    {
        return 0;
    }
    return serializeJson(doc, buf, cap);
}
} // namespace ConfigCodec
