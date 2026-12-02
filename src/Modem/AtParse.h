/**
 * SMS Gateway Pro
 *
 * AtParse - the pure part of the AT engine (no Arduino, unit-tested
 * natively in test/test_at_parse): what a line from the modem is, and the
 * fields of the answers and URCs the modem task uses.
 *
 * A line is a final result (OK, ERROR, +CME ERROR: n, +CMS ERROR: n), the
 * prompt "> " (no line end; the reader reports it on its own), an echo of
 * a command ("AT..." before ATE0), an unsolicited result code or an
 * information line of the command in progress. URCs are told apart by
 * their prefix (M0: "+CDSI" arrives between "> " and the result of the
 * next CMGS, "+CMTI" during any command). "+CPIN:" and "+CEREG:" / "+CREG:"
 * are also answers: the caller passes the prefix of the command in
 * progress, and a line with that prefix is the command's.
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
#include <cstdlib>
#include <cstring>

namespace AtParse
{
enum class Line : uint8_t
{
    Empty,
    Ok,
    Error,     // plain ERROR
    CmeError,  // +CME ERROR: <n> (code)
    CmsError,  // +CMS ERROR: <n> (code)
    Prompt,    // "> "
    Echo,      // "AT..." (echo before ATE0)
    Urc,       // see Urc
    Info,      // anything else: an answer line of the command in progress
};

enum class Urc : uint8_t
{
    None,
    Cmti,      // +CMTI: "ME",<idx>  new message stored
    Cdsi,      // +CDSI: "ME",<idx>  status report stored
    Cmt,       // +CMT: ... (followed by a PDU line; class 0 / mt=2)
    Cds,       // +CDS: ... (followed by a PDU line)
    Ring,      // RING
    Clip,      // +CLIP: "<number>",<type>,...
    AtReady,   // *ATREADY: 1 (the modem booted)
    Cpin,      // +CPIN: READY / SIM PIN / ...
    SmsDone,   // SMS DONE (SMS ready after boot)
    PbDone,    // PB DONE
    PowerDown, // POWERD DOWN / NORMAL POWER DOWN
    SmsFull,   // +SMS FULL
    Reg,       // +CREG: / +CEREG: / +CGREG: (unsolicited form)
    Noise,     // known, ignored: +CGEV, +CTZV, +CTZE, *PSUTTZ, DST:, VOICE CALL, NO CARRIER, MISSED_CALL, ...
};

inline bool startsWith(const char *s, const char *p)
{
    return strncmp(s, p, strlen(p)) == 0;
}

inline Urc urcOf(const char *s)
{
    struct Prefix
    {
        const char *p;
        Urc u;
    };
    static const Prefix TABLE[] = {
        {"+CMTI:", Urc::Cmti},       {"+CDSI:", Urc::Cdsi},           {"+CMT:", Urc::Cmt},
        {"+CDS:", Urc::Cds},         {"RING", Urc::Ring},             {"+CLIP:", Urc::Clip},
        {"*ATREADY:", Urc::AtReady}, {"+CPIN:", Urc::Cpin},           {"SMS DONE", Urc::SmsDone},
        {"PB DONE", Urc::PbDone},    {"POWERD DOWN", Urc::PowerDown}, {"NORMAL POWER DOWN", Urc::PowerDown},
        {"+SMS FULL", Urc::SmsFull}, {"+CREG:", Urc::Reg},            {"+CEREG:", Urc::Reg},
        {"+CGREG:", Urc::Reg},       {"+CGEV:", Urc::Noise},          {"+CTZV:", Urc::Noise},
        {"+CTZE:", Urc::Noise},      {"*PSUTTZ:", Urc::Noise},        {"DST:", Urc::Noise},
        {"VOICE CALL:", Urc::Noise}, {"NO CARRIER", Urc::Noise},      {"MISSED_CALL:", Urc::Noise},
        {"+CCWA:", Urc::Noise},      {"+CUSD:", Urc::Noise},          {"+CPSI:", Urc::Noise},
        {"+CNMP:", Urc::Noise},      {"+QIND:", Urc::Noise},          {"+CMGRMI:", Urc::Noise},
        {"*CNTI:", Urc::Noise},      {"+CFUN:", Urc::Noise},
    };
    for (const Prefix &p : TABLE)
    {
        if (startsWith(s, p.p))
        {
            return p.u;
        }
    }
    return Urc::None;
}

// Number after "<prefix>" (e.g. "+CMS ERROR:"), -1 when there is none
inline int codeAfter(const char *s, size_t prefixLen)
{
    s += prefixLen;
    while (*s == ' ')
    {
        s++;
    }
    if (*s < '0' || *s > '9')
    {
        return -1;
    }
    long v = strtol(s, nullptr, 10);
    return v > 65535 ? 65535 : (int)v;
}

// Classifies a complete line (without CR LF). pending = the response
// prefix of the command in progress ("+CPIN:", "+CEREG:", ...; nullptr /
// "" = none): a line with that prefix is the command's answer, not a URC.
// code = the error code of CmeError / CmsError (-1 = none given)
inline Line classify(const char *s, const char *pending, int &code, Urc &urc)
{
    code = -1;
    urc = Urc::None;
    if (!s || !*s)
    {
        return Line::Empty;
    }
    if (strcmp(s, "OK") == 0)
    {
        return Line::Ok;
    }
    if (strcmp(s, "ERROR") == 0)
    {
        return Line::Error;
    }
    if (startsWith(s, "+CME ERROR:"))
    {
        code = codeAfter(s, 11);
        return Line::CmeError;
    }
    if (startsWith(s, "+CMS ERROR:"))
    {
        code = codeAfter(s, 11);
        return Line::CmsError;
    }
    if (strcmp(s, ">") == 0 || strcmp(s, "> ") == 0)
    {
        return Line::Prompt;
    }
    if ((s[0] == 'A' || s[0] == 'a') && (s[1] == 'T' || s[1] == 't'))
    {
        return Line::Echo;
    }
    if (pending && *pending && startsWith(s, pending))
    {
        return Line::Info;
    }
    urc = urcOf(s);
    return urc == Urc::None ? Line::Info : Line::Urc;
}

// --- fields ---------------------------------------------------------------------------------

// Splits the fields after "<prefix>: " at commas outside quotes. Fields
// point into buf (a copy, quotes removed). Returns the field count
inline size_t fields(const char *line, char *buf, size_t cap, const char **out, size_t maxFields)
{
    const char *colon = strchr(line, ':');
    const char *s = colon ? colon + 1 : line;
    while (*s == ' ')
    {
        s++;
    }
    size_t n = 0, k = 0;
    if (cap == 0 || maxFields == 0)
    {
        return 0;
    }
    bool quoted = false;
    out[n++] = buf;
    for (; *s && k + 1 < cap; s++)
    {
        if (*s == '"')
        {
            quoted = !quoted;
            continue;
        }
        if (*s == ',' && !quoted)
        {
            buf[k++] = '\0';
            if (n == maxFields)
            {
                return n;
            }
            out[n++] = buf + k;
            continue;
        }
        buf[k++] = *s;
    }
    buf[k] = '\0';
    return n;
}

inline bool toInt(const char *s, long &v)
{
    if (!s || !*s)
    {
        return false;
    }
    char *end = nullptr;
    v = strtol(s, &end, 10);
    return end && *end == '\0';
}

// +CMGL: <index>,<stat>,[<alpha>],<length>
inline bool cmglHeader(const char *line, int &index, int &stat, int &length)
{
    if (!startsWith(line, "+CMGL:"))
    {
        return false;
    }
    char buf[64];
    const char *f[5];
    const size_t n = fields(line, buf, sizeof(buf), f, 5);
    long a, b, c;
    if (n < 4 || !toInt(f[0], a) || !toInt(f[1], b) || !toInt(f[n - 1], c))
    {
        return false;
    }
    if (a < 0 || a > 65535 || b < 0 || b > 3 || c < 1 || c > 255)
    {
        return false;
    }
    index = (int)a;
    stat = (int)b;
    length = (int)c;
    return true;
}

// +CMGR: <stat>,[<alpha>],<length>
inline bool cmgrHeader(const char *line, int &stat, int &length)
{
    if (!startsWith(line, "+CMGR:"))
    {
        return false;
    }
    char buf[64];
    const char *f[4];
    const size_t n = fields(line, buf, sizeof(buf), f, 4);
    long b, c;
    if (n < 3 || !toInt(f[0], b) || !toInt(f[n - 1], c) || b < 0 || b > 3 || c < 1 || c > 255)
    {
        return false;
    }
    stat = (int)b;
    length = (int)c;
    return true;
}

// +CMTI: "ME",<index> / +CDSI: "SM",<index>; storage = "ME" / "SM" / ...
inline bool storedIndication(const char *line, char storage[4], int &index)
{
    char buf[32];
    const char *f[3];
    const size_t n = fields(line, buf, sizeof(buf), f, 3);
    long v;
    if (n != 2 || !toInt(f[1], v) || v < 0 || v > 65535 || strlen(f[0]) > 3)
    {
        return false;
    }
    strcpy(storage, f[0]);
    index = (int)v;
    return true;
}

// +CSQ: <rssi>,<ber>; dBm = -113 + 2 * rssi (99 = unknown -> 0)
inline bool csq(const char *line, int &rssi, int &dbm)
{
    if (!startsWith(line, "+CSQ:"))
    {
        return false;
    }
    char buf[24];
    const char *f[3];
    long v;
    if (fields(line, buf, sizeof(buf), f, 3) < 1 || !toInt(f[0], v) || v < 0 || v > 199)
    {
        return false;
    }
    rssi = (int)v;
    dbm = v <= 31 ? -113 + 2 * (int)v : 0;
    return true;
}

// +CREG: <n>,<stat>[,...] (answer) or +CREG: <stat>[,...] (URC with n=1).
// answer = the line answers AT+CREG? (has <n> first)
inline bool regStat(const char *line, bool answer, int &stat)
{
    char buf[64];
    const char *f[6];
    const size_t n = fields(line, buf, sizeof(buf), f, 6);
    long v;
    const size_t i = answer ? 1 : 0;
    if (n <= i || !toInt(f[i], v) || v < 0 || v > 11)
    {
        return false;
    }
    stat = (int)v;
    return true;
}

inline bool registered(int stat)
{
    return stat == 1 || stat == 5; // home / roaming
}

inline const char *regText(int stat)
{
    switch (stat)
    {
    case 0:
        return "not registered";
    case 1:
        return "registered (home)";
    case 2:
        return "searching";
    case 3:
        return "registration denied";
    case 4:
        return "unknown";
    case 5:
        return "registered (roaming)";
    default:
        return "other";
    }
}

// +COPS: <mode>[,<format>,"<oper>"[,<AcT>]]; name "" when not given
inline bool cops(const char *line, char *name, size_t cap, int &act)
{
    if (!startsWith(line, "+COPS:") || cap == 0)
    {
        return false;
    }
    char buf[96];
    const char *f[5];
    const size_t n = fields(line, buf, sizeof(buf), f, 5);
    name[0] = '\0';
    act = -1;
    if (n < 1)
    {
        return false;
    }
    if (n >= 3)
    {
        strncpy(name, f[2], cap - 1);
        name[cap - 1] = '\0';
    }
    long v;
    if (n >= 4 && toInt(f[3], v))
    {
        act = (int)v;
    }
    return true;
}

// +CPMS: <used1>,<total1>,... (answer to AT+CPMS=) or
// +CPMS: "<mem1>",<used1>,<total1>,... (answer to AT+CPMS?): the first
// storage's counts
inline bool cpms(const char *line, int &used, int &total)
{
    if (!startsWith(line, "+CPMS:"))
    {
        return false;
    }
    char buf[96];
    const char *f[9];
    const size_t n = fields(line, buf, sizeof(buf), f, 9);
    long a, b;
    size_t i = 0;
    if (n >= 1 && !toInt(f[0], a))
    {
        i = 1; // starts with the storage name
    }
    if (n < i + 2 || !toInt(f[i], a) || !toInt(f[i + 1], b) || a < 0 || b < 0 || a > b)
    {
        return false;
    }
    used = (int)a;
    total = (int)b;
    return true;
}

// +CPMS: "<mem1>",<used1>,<total1>,... (answer to AT+CPMS?): the name of
// the first storage, so the modem task can check where it is reading.
// false for the answer to AT+CPMS= (no names) or a malformed line
inline bool cpmsStorage(const char *line, char name[4])
{
    if (!startsWith(line, "+CPMS:"))
    {
        return false;
    }
    char buf[96];
    const char *f[9];
    const size_t n = fields(line, buf, sizeof(buf), f, 9);
    long v;
    if (n < 3 || toInt(f[0], v) || strlen(f[0]) < 2 || strlen(f[0]) > 3)
    {
        return false;
    }
    strcpy(name, f[0]);
    return true;
}

// +CSCA: "<number>",<type>; number "" when empty
inline bool csca(const char *line, char *number, size_t cap)
{
    if (!startsWith(line, "+CSCA:") || cap == 0)
    {
        return false;
    }
    char buf[64];
    const char *f[3];
    const size_t n = fields(line, buf, sizeof(buf), f, 3);
    if (n < 1)
    {
        return false;
    }
    strncpy(number, f[0], cap - 1);
    number[cap - 1] = '\0';
    return true;
}

// +CLIP: "<number>",<type>,...: number "" when withheld
inline bool clip(const char *line, char *number, size_t cap)
{
    if (!startsWith(line, "+CLIP:") || cap == 0)
    {
        return false;
    }
    char buf[96];
    const char *f[3];
    const size_t n = fields(line, buf, sizeof(buf), f, 3);
    if (n < 1)
    {
        return false;
    }
    strncpy(number, f[0], cap - 1);
    number[cap - 1] = '\0';
    return true;
}

enum class Sim : uint8_t
{
    Unknown,
    Ready,
    Pin,   // SIM PIN
    Puk,   // SIM PUK
    Other, // PH-SIM PIN, SIM PIN2, NOT READY, NOT INSERTED, ...
};

inline Sim cpin(const char *line)
{
    if (!startsWith(line, "+CPIN:"))
    {
        return Sim::Unknown;
    }
    const char *s = line + 6;
    while (*s == ' ')
    {
        s++;
    }
    if (strcmp(s, "READY") == 0)
    {
        return Sim::Ready;
    }
    if (strcmp(s, "SIM PIN") == 0)
    {
        return Sim::Pin;
    }
    if (strcmp(s, "SIM PUK") == 0)
    {
        return Sim::Puk;
    }
    return Sim::Other;
}

// +CCLK: "yy/MM/dd,hh:mm:ss±zz" (local time, zone in quarter hours) ->
// seconds since 1970 UTC. false for a malformed answer and for a clock
// before 2024 (M0: it reads 70/01/01 before the network time arrived)
inline bool cclk(const char *line, int64_t &epochUtc, int &tzQuarters)
{
    if (!startsWith(line, "+CCLK:"))
    {
        return false;
    }
    const char *q = strchr(line, '"');
    if (!q)
    {
        return false;
    }
    q++;
    // yy/MM/dd,hh:mm:ss±zz
    int v[7];
    const char seps[] = "//,::";
    for (int i = 0; i < 6; i++)
    {
        if (q[0] < '0' || q[0] > '9' || q[1] < '0' || q[1] > '9')
        {
            return false;
        }
        v[i] = (q[0] - '0') * 10 + (q[1] - '0');
        q += 2;
        if (i < 5)
        {
            if (*q != seps[i])
            {
                return false;
            }
            q++;
        }
    }
    int sign = 1;
    if (*q == '+' || *q == '-')
    {
        sign = *q == '-' ? -1 : 1;
        q++;
        if (q[0] < '0' || q[0] > '9')
        {
            return false;
        }
        v[6] = q[0] - '0';
        q++;
        if (*q >= '0' && *q <= '9')
        {
            v[6] = v[6] * 10 + (*q - '0');
            q++;
        }
    }
    else
    {
        v[6] = 0;
    }
    if (*q != '"')
    {
        return false;
    }
    const int yy = v[0], mo = v[1], dd = v[2], hh = v[3], mi = v[4], ss = v[5];
    // yy 70..99 = 1970.. (the clock before the network time), < 24 = before this firmware
    if (yy < 24 || yy >= 70 || mo < 1 || mo > 12 || dd < 1 || dd > 31 || hh > 23 || mi > 59 || ss > 59 || v[6] > 56)
    {
        return false;
    }
    tzQuarters = sign * v[6];
    const int y = 2000 + yy - (mo <= 2 ? 1 : 0);
    const int era = y / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned mp = (unsigned)(mo + (mo > 2 ? -3 : 9));
    const unsigned doy = (153 * mp + 2) / 5 + (unsigned)dd - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    const int64_t days = (int64_t)era * 146097 + doe - 719468;
    epochUtc = days * 86400 + hh * 3600 + mi * 60 + ss - (int64_t)tzQuarters * 900;
    return true;
}

// Is the line a PDU (hex digits only, even length)?
inline bool isHexLine(const char *s, size_t len)
{
    if (len == 0 || (len & 1))
    {
        return false;
    }
    for (size_t i = 0; i < len; i++)
    {
        const char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')))
        {
            return false;
        }
    }
    return true;
}
} // namespace AtParse
