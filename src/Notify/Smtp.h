/**
 * SMS Gateway Pro
 *
 * Smtp - the minimal SMTP client of the e-mail channel (design 5.7,
 * RFC 5321), without I/O: the notification task reads reply lines from
 * the socket into SmtpReply and sends what SmtpSession asks for, with a
 * timeout per step.
 *
 * - Replies are parsed strictly: every line is three digits (2xx-5xx)
 *   and "-" (more lines follow) or " " / the end (the last line), the
 *   same code on every line, at most 512 characters a line (RFC 5321
 *   4.5.3.1.5) and 32 lines; anything else is a protocol error (the
 *   attempt fails as temporary: retried with backoff).
 * - Dialogue: 220 greeting -> EHLO (HELO when EHLO is refused with 5xx,
 *   no AUTH is wanted and no STARTTLS is needed) -> with STARTTLS: the
 *   server must offer it in its EHLO reply (else the attempt fails - never
 *   continued without TLS), "STARTTLS" -> 220 -> the caller runs the TLS
 *   handshake on the same connection (Act::StartTls; any byte the server
 *   sent after the 220 is a protocol error) -> EHLO again (the
 *   capabilities of the encrypted session count, RFC 3207) -> AUTH PLAIN,
 *   else AUTH LOGIN (whichever the server offers; neither offered =
 *   permanent failure) -> MAIL FROM -> RCPT TO each recipient -> DATA ->
 *   the message and "." -> QUIT. SMTPS: the caller runs TLS before the
 *   greeting (SmtpJob::tls).
 * - Outcome: 2xx after the message = delivered. A 4xx anywhere (and any
 *   connection error, timeout or malformed reply, decided by the caller)
 *   = temporary: the mail is tried again later; a 5xx = permanent: given
 *   up (counted, the error kept for /status). A recipient refused with
 *   5xx is skipped (the others still get the mail; counted); all refused
 *   = permanent. A recipient refused with 4xx aborts the attempt before
 *   DATA (nobody got it), so a retry never sends a duplicate to the ones
 *   that accepted.
 * - AUTH over a connection without TLS only when SmtpJob::authPlain is set
 *   (the settings ask for it explicitly; the password is then readable on
 *   the network); it never appears in an error text or the log.
 *
 * Pure C++, unit-tested natively against a scripted server
 * (test/test_notify_smtp).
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

#include "Mime.h"

namespace Notify
{
class SmtpReply
{
public:
    static constexpr size_t REPLY_LINE_MAX = 512;
    static constexpr size_t LINES_MAX = 32;
    static constexpr size_t TEXT_MAX = 80;

    enum class Feed : uint8_t
    {
        More, // a continuation line: read the next
        Done, // the reply is complete
        Bad,  // malformed
    };

    void reset()
    {
        code_ = 0;
        lines_ = 0;
        text_[0] = '\0';
        authPlain_ = authLogin_ = startTls_ = false;
    }

    // One line without its CRLF
    Feed feed(const char *line, size_t n)
    {
        if (n < 3 || n > REPLY_LINE_MAX || ++lines_ > LINES_MAX)
        {
            return Feed::Bad;
        }
        for (size_t i = 0; i < 3; i++)
        {
            if (line[i] < '0' || line[i] > '9')
            {
                return Feed::Bad;
            }
        }
        const int code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
        if (line[0] < '2' || line[0] > '5' || (code_ && code != code_))
        {
            return Feed::Bad;
        }
        if (n > 3 && line[3] != ' ' && line[3] != '-')
        {
            return Feed::Bad;
        }
        const bool more = n > 3 && line[3] == '-';
        const char *text = n > 4 ? line + 4 : "";
        const size_t tl = n > 4 ? n - 4 : 0;
        if (!code_)
        {
            code_ = code;
            size_t k = 0;
            for (size_t i = 0; i < tl && k < TEXT_MAX; i++)
            {
                const unsigned char c = (unsigned char)text[i];
                text_[k++] = c >= 0x20 && c < 0x7F ? (char)c : '?';
            }
            text_[k] = '\0';
        }
        capabilities(text, tl);
        return more ? Feed::More : Feed::Done;
    }

    int code() const { return code_; }
    const char *text() const { return text_; }
    // EHLO capabilities seen (AUTH PLAIN / LOGIN; also "AUTH=" of old servers)
    bool authPlain() const { return authPlain_; }
    bool authLogin() const { return authLogin_; }
    bool startTls() const { return startTls_; }

private:
    static bool tokenIs(const char *t, size_t n, const char *w)
    {
        const size_t k = strlen(w);
        if (n != k)
        {
            return false;
        }
        for (size_t i = 0; i < n; i++)
        {
            char c = t[i];
            if (c >= 'a' && c <= 'z')
            {
                c = (char)(c - 32);
            }
            if (c != w[i])
            {
                return false;
            }
        }
        return true;
    }
    void capabilities(const char *t, size_t n)
    {
        if (tokenIs(t, n, "STARTTLS"))
        {
            startTls_ = true;
            return;
        }
        if (n < 5 || !tokenIs(t, 4, "AUTH") || (t[4] != ' ' && t[4] != '='))
        {
            return;
        }
        size_t i = 5;
        while (i < n)
        {
            while (i < n && t[i] == ' ')
            {
                i++;
            }
            const size_t s = i;
            while (i < n && t[i] != ' ')
            {
                i++;
            }
            authPlain_ = authPlain_ || tokenIs(t + s, i - s, "PLAIN");
            authLogin_ = authLogin_ || tokenIs(t + s, i - s, "LOGIN");
        }
    }

    int code_ = 0;
    size_t lines_ = 0;
    char text_[TEXT_MAX + 1] = "";
    bool authPlain_ = false, authLogin_ = false, startTls_ = false;
};

struct SmtpJob
{
    const char *ehlo = "sms-gateway";
    const char *from = "";
    const char *const *rcpt = nullptr;
    size_t rcptCount = 0;
    const char *user = ""; // "" = no AUTH
    const char *pass = "";
    bool startTls = false;  // upgrade with STARTTLS after the first EHLO (never continue without)
    bool tls = false;       // the connection is TLS from the start (SMTPS)
    bool authPlain = false; // AUTH allowed on a connection without TLS
};

class SmtpSession
{
public:
    enum class Step : uint8_t
    {
        Greeting,
        Ehlo,
        Helo,
        StartTls,      // after "STARTTLS": 220, then the handshake
        AuthPlain,
        AuthLogin,     // after "AUTH LOGIN": 334 for the user name
        AuthLoginUser, // after the user name: 334 for the password
        AuthLoginPass, // after the password: 235
        MailFrom,
        Rcpt,
        Data,
        Body,
        Quit,
        Done,
    };
    enum class Act : uint8_t
    {
        Send,     // send cmd(), then read a reply
        SendBody, // send the message and "\r\n.\r\n", then read a reply
        StartTls, // run the TLS handshake on the connection, then tlsUp()
        Close,    // the dialogue is over: close the connection
    };
    enum class Outcome : uint8_t
    {
        None,
        Delivered,
        Temporary,
        Permanent,
    };

    void begin(const SmtpJob &j)
    {
        job_ = j;
        step_ = Step::Greeting;
        outcome_ = Outcome::None;
        rcptIndex_ = 0;
        accepted_ = rejected_ = 0;
        failCode_ = 0;
        failStep_ = Step::Greeting;
        failText_[0] = '\0';
        cmd_[0] = '\0';
        tls_ = j.tls;
    }

    bool tls() const { return tls_; }

    // The handshake after Act::StartTls succeeded: EHLO again
    Act tlsUp()
    {
        tls_ = true;
        return send(Step::Ehlo, "EHLO %s\r\n", job_.ehlo);
    }

    Step step() const { return step_; }
    Outcome outcome() const { return outcome_; }
    const char *cmd() const { return cmd_; }
    size_t accepted() const { return accepted_; }
    size_t rejected() const { return rejected_; }
    int failCode() const { return failCode_; }
    Step failStep() const { return failStep_; }
    const char *failText() const { return failText_; }

    // The caller could not finish the step (connection error, timeout,
    // malformed reply): temporary
    void ioFailed(const char *why)
    {
        if (outcome_ == Outcome::None)
        {
            fail(Outcome::Temporary, 0, why);
        }
        step_ = Step::Done;
    }

    SmtpSession() = default;
    SmtpSession(const SmtpSession &) = delete;
    SmtpSession &operator=(const SmtpSession &) = delete;
    // The AUTH commands carry the password (base64): never left behind
    ~SmtpSession() { memset(cmd_, 0, sizeof(cmd_)); }

    // A complete reply to the current step: what to do next
    Act onReply(const SmtpReply &r)
    {
        memset(cmd_, 0, sizeof(cmd_)); // the previous command (an AUTH line) is not kept
        const int c = r.code();
        const int cls = c / 100;
        switch (step_)
        {
        case Step::Greeting:
            if (c == 220)
            {
                return send(Step::Ehlo, "EHLO %s\r\n", job_.ehlo);
            }
            return failQuit(r);
        case Step::Ehlo:
            if (cls == 2)
            {
                if (job_.startTls && !tls_)
                {
                    if (!r.startTls())
                    {
                        fail(Outcome::Permanent, 0, "the server does not offer STARTTLS (not continued without TLS)");
                        return quit();
                    }
                    snprintf(cmd_, sizeof(cmd_), "STARTTLS\r\n");
                    step_ = Step::StartTls;
                    return Act::Send;
                }
                return afterHello(r.authPlain(), r.authLogin());
            }
            if (cls == 5 && !job_.user[0] && !job_.startTls && !tls_)
            {
                return send(Step::Helo, "HELO %s\r\n", job_.ehlo); // an old server without ESMTP
            }
            return failQuit(r);
        case Step::StartTls:
            if (c == 220)
            {
                return Act::StartTls;
            }
            return failQuit(r);
        case Step::Helo:
            if (cls == 2)
            {
                return afterHello(false, false);
            }
            return failQuit(r);
        case Step::AuthPlain:
        case Step::AuthLoginPass:
            if (c == 235)
            {
                return mailFrom();
            }
            return failQuit(r);
        case Step::AuthLogin:
        case Step::AuthLoginUser:
            if (c == 334)
            {
                const bool user = step_ == Step::AuthLogin;
                const char *v = user ? job_.user : job_.pass;
                Out o(cmd_, sizeof(cmd_));
                base64(o, (const uint8_t *)v, strlen(v));
                o.crlf();
                step_ = user ? Step::AuthLoginUser : Step::AuthLoginPass;
                return Act::Send;
            }
            return failQuit(r);
        case Step::MailFrom:
            if (cls == 2)
            {
                return nextRcpt();
            }
            return failQuit(r);
        case Step::Rcpt:
            if (cls == 2)
            {
                accepted_++;
            }
            else if (cls == 5)
            {
                rejected_++;
                keep(c, r.text()); // reported even when the others accepted
            }
            else
            {
                return failQuit(r); // 4xx: nobody gets it now, all of it again later
            }
            rcptIndex_++;
            return nextRcpt();
        case Step::Data:
            if (c == 354)
            {
                step_ = Step::Body;
                return Act::SendBody;
            }
            return failQuit(r);
        case Step::Body:
            if (cls == 2)
            {
                outcome_ = Outcome::Delivered;
                return quit();
            }
            return failQuit(r);
        case Step::Quit:
        case Step::Done:
            step_ = Step::Done;
            return Act::Close;
        }
        return Act::Close;
    }

private:
    Act send(Step next, const char *fmt, const char *arg)
    {
        snprintf(cmd_, sizeof(cmd_), fmt, arg);
        step_ = next;
        return Act::Send;
    }

    Act afterHello(bool plain, bool login)
    {
        if (!job_.user[0])
        {
            return mailFrom();
        }
        if (!tls_ && !job_.authPlain)
        {
            fail(Outcome::Permanent, 0, "AUTH without TLS is not allowed (settings)");
            return quit();
        }
        if (plain)
        {
            // "\0user\0pass" in base64 (RFC 4616)
            uint8_t raw[2 + 64 + 64];
            const size_t ul = strnlen(job_.user, 64), pl = strnlen(job_.pass, 64);
            size_t n = 0;
            raw[n++] = 0;
            memcpy(raw + n, job_.user, ul);
            n += ul;
            raw[n++] = 0;
            memcpy(raw + n, job_.pass, pl);
            n += pl;
            Out o(cmd_, sizeof(cmd_));
            o.put("AUTH PLAIN ");
            base64(o, raw, n);
            o.crlf();
            memset(raw, 0, sizeof(raw));
            step_ = Step::AuthPlain;
            return Act::Send;
        }
        if (login)
        {
            snprintf(cmd_, sizeof(cmd_), "AUTH LOGIN\r\n");
            step_ = Step::AuthLogin;
            return Act::Send;
        }
        fail(Outcome::Permanent, 0, "the server offers no AUTH PLAIN / LOGIN");
        return quit();
    }

    Act mailFrom() { return send(Step::MailFrom, "MAIL FROM:<%s>\r\n", job_.from); }

    Act nextRcpt()
    {
        if (rcptIndex_ < job_.rcptCount)
        {
            return send(Step::Rcpt, "RCPT TO:<%s>\r\n", job_.rcpt[rcptIndex_]);
        }
        if (accepted_ == 0)
        {
            outcome_ = Outcome::Permanent; // every recipient refused (the error kept)
            failStep_ = Step::Rcpt;
            return quit();
        }
        snprintf(cmd_, sizeof(cmd_), "DATA\r\n");
        step_ = Step::Data;
        return Act::Send;
    }

    Act quit()
    {
        snprintf(cmd_, sizeof(cmd_), "QUIT\r\n");
        step_ = Step::Quit;
        return Act::Send;
    }

    void keep(int code, const char *text)
    {
        failCode_ = code;
        failStep_ = step_;
        snprintf(failText_, sizeof(failText_), "%s", text);
    }

    void fail(Outcome o, int code, const char *text)
    {
        outcome_ = o;
        keep(code, text);
    }

    Act failQuit(const SmtpReply &r)
    {
        fail(r.code() / 100 == 5 ? Outcome::Permanent : Outcome::Temporary, r.code(), r.text());
        if (step_ == Step::Greeting)
        {
            step_ = Step::Done;
            return Act::Close; // nothing to say to a server that refused us
        }
        return quit();
    }

    SmtpJob job_;
    Step step_ = Step::Greeting;
    Outcome outcome_ = Outcome::None;
    size_t rcptIndex_ = 0;
    size_t accepted_ = 0, rejected_ = 0;
    int failCode_ = 0;
    Step failStep_ = Step::Greeting;
    char failText_[SmtpReply::TEXT_MAX + 1] = "";
    char cmd_[224] = "";
    bool tls_ = false;
};

inline const char *smtpStepName(SmtpSession::Step s)
{
    switch (s)
    {
    case SmtpSession::Step::Greeting:
        return "greeting";
    case SmtpSession::Step::Ehlo:
        return "EHLO";
    case SmtpSession::Step::Helo:
        return "HELO";
    case SmtpSession::Step::StartTls:
        return "STARTTLS";
    case SmtpSession::Step::AuthPlain:
    case SmtpSession::Step::AuthLogin:
    case SmtpSession::Step::AuthLoginUser:
    case SmtpSession::Step::AuthLoginPass:
        return "AUTH";
    case SmtpSession::Step::MailFrom:
        return "MAIL FROM";
    case SmtpSession::Step::Rcpt:
        return "RCPT TO";
    case SmtpSession::Step::Data:
        return "DATA";
    case SmtpSession::Step::Body:
        return "message";
    case SmtpSession::Step::Quit:
        return "QUIT";
    case SmtpSession::Step::Done:
        return "done";
    }
    return "?";
}
// A failure before the recipients (greeting, EHLO / HELO, AUTH, MAIL FROM)
// says nothing about the mail: the channel is failing - the
// mail is kept and retried with backoff
inline bool sessionStep(SmtpSession::Step s)
{
    using S = SmtpSession::Step;
    return s == S::Greeting || s == S::Ehlo || s == S::Helo || s == S::StartTls || s == S::AuthPlain ||
           s == S::AuthLogin ||
           s == S::AuthLoginUser || s == S::AuthLoginPass || s == S::MailFrom;
}

// A mail that failed (an event's, or the summary of skipped events, M6) is
// given up on a 5xx for the mail itself, or once it kept failing for the
// backoff's 24 h; otherwise retried
inline bool giveUpMail(SmtpSession::Outcome o, SmtpSession::Step failStep, bool backoffExpired)
{
    return (o == SmtpSession::Outcome::Permanent && !sessionStep(failStep)) || backoffExpired;
}

} // namespace Notify
