/**
 * Native tests of the e-mail channel's pure parts: the SMTP reply parser
 * (multi-line, malformed), the SMTP dialogue against a scripted fake
 * server (plain, AUTH PLAIN / LOGIN, HELO fallback, 4xx / 5xx at every
 * step, refused recipients), the MIME encoders (base64, quoted-printable,
 * RFC 2047 subjects, dot-stuffing, line lengths) and the composed mail
 * (decoded back and compared; an SMS text cannot add a header or end the
 * DATA phase).
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <string>
#include <vector>

#include "../../src/Notify/Mail.h"
#include "../../src/Notify/Smtp.h"

using namespace Notify;

void setUp(void) {}
void tearDown(void) {}

// --- reply parser ------------------------------------------------------------------------------

static SmtpReply::Feed feed(SmtpReply &r, const char *l)
{
    return r.feed(l, strlen(l));
}

static void test_reply_single_and_multiline(void)
{
    SmtpReply r;
    r.reset();
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::Done, (int)feed(r, "220 relay.example ESMTP ready"));
    TEST_ASSERT_EQUAL(220, r.code());
    TEST_ASSERT_EQUAL_STRING("relay.example ESMTP ready", r.text());
    r.reset();
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::More, (int)feed(r, "250-relay.example greets you"));
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::More, (int)feed(r, "250-SIZE 10240000"));
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::More, (int)feed(r, "250-auth login plain"));
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::Done, (int)feed(r, "250 8BITMIME"));
    TEST_ASSERT_EQUAL(250, r.code());
    TEST_ASSERT_TRUE(r.authPlain());
    TEST_ASSERT_TRUE(r.authLogin());
    TEST_ASSERT_EQUAL_STRING("relay.example greets you", r.text());
    r.reset();
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::More, (int)feed(r, "250-x"));
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::Done, (int)feed(r, "250 AUTH=LOGIN"));
    TEST_ASSERT_FALSE(r.authPlain());
    TEST_ASSERT_TRUE(r.authLogin());
    r.reset();
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::Done, (int)feed(r, "250")); // code alone
    r.reset();
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::Done, (int)feed(r, "250 AUTHENTICATE PLAIN")); // not AUTH
    TEST_ASSERT_FALSE(r.authPlain());
}

static void test_reply_malformed(void)
{
    const char *bad[] = {"", "25", "2x0 hi", "150 too low", "650 too high", "250xhello", "abc"};
    for (const char *b : bad)
    {
        SmtpReply r;
        r.reset();
        TEST_ASSERT_EQUAL_MESSAGE((int)SmtpReply::Feed::Bad, (int)feed(r, b), b);
    }
    // another code on a continuation line
    SmtpReply r;
    r.reset();
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::More, (int)feed(r, "250-a"));
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::Bad, (int)feed(r, "251 b"));
    // a line over 512 characters, more than 32 lines
    r.reset();
    std::string longLine = "250 " + std::string(509, 'x');
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::Bad, (int)feed(r, longLine.c_str()));
    r.reset();
    for (int i = 0; i < 32; i++)
    {
        TEST_ASSERT_EQUAL((int)SmtpReply::Feed::More, (int)feed(r, "250-x"));
    }
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::Bad, (int)feed(r, "250 x"));
    // control characters in the text are not kept
    r.reset();
    feed(r, "550 no\x01such\x7fuser");
    TEST_ASSERT_EQUAL_STRING("no?such?user", r.text());
}

// --- dialogue against a scripted server ----------------------------------------------------------

struct Server
{
    // reply lines (several joined with \n) per command in order: the greeting first
    std::vector<std::string> replies;
    std::vector<std::string> seen; // the commands the client sent (without CRLF)
    bool failTls = false;          // the TLS handshake after STARTTLS fails
};

// Runs the session to the end; returns the outcome
static SmtpSession::Outcome run(Server &sv, const SmtpJob &job, SmtpSession &s, bool &bodySent)
{
    s.begin(job);
    bodySent = false;
    size_t k = 0;
    for (int guard = 0; guard < 40; guard++)
    {
        if (k >= sv.replies.size())
        {
            s.ioFailed("connection closed");
            return s.outcome();
        }
        SmtpReply r;
        r.reset();
        std::string block = sv.replies[k++];
        size_t pos = 0;
        SmtpReply::Feed f = SmtpReply::Feed::More;
        while (f == SmtpReply::Feed::More && pos <= block.size())
        {
            const size_t e = block.find('\n', pos);
            const std::string l = block.substr(pos, e == std::string::npos ? std::string::npos : e - pos);
            f = r.feed(l.c_str(), l.size());
            pos = e == std::string::npos ? block.size() + 1 : e + 1;
        }
        if (f != SmtpReply::Feed::Done)
        {
            s.ioFailed("malformed reply");
            return s.outcome();
        }
        SmtpSession::Act a = s.onReply(r);
        if (a == SmtpSession::Act::Close)
        {
            return s.outcome();
        }
        if (a == SmtpSession::Act::StartTls)
        {
            // the caller's handshake on the same connection
            sv.seen.push_back("<tls>");
            if (sv.failTls)
            {
                s.ioFailed("TLS handshake failed");
                return s.outcome();
            }
            a = s.tlsUp();
        }
        if (a == SmtpSession::Act::SendBody)
        {
            bodySent = true;
            sv.seen.push_back("<body>");
            continue;
        }
        std::string c = s.cmd();
        TEST_ASSERT_TRUE(c.size() >= 2 && c.substr(c.size() - 2) == "\r\n");
        TEST_ASSERT_EQUAL(std::string::npos, c.substr(0, c.size() - 2).find_first_of("\r\n"));
        sv.seen.push_back(c.substr(0, c.size() - 2));
    }
    TEST_FAIL_MESSAGE("dialogue did not end");
    return SmtpSession::Outcome::None;
}

static const char *const RCPT2[] = {"ops@example.com", "it@example.com"};

static SmtpJob job(bool auth)
{
    SmtpJob j;
    j.ehlo = "gw.example.com";
    j.from = "sms-gw@example.com";
    j.rcpt = RCPT2;
    j.rcptCount = 2;
    j.user = auth ? "smsgw" : "";
    j.pass = auth ? "s3cret pw" : "";
    j.authPlain = auth; // the plain-SMTP tests: AUTH without TLS allowed explicitly
    return j;
}

static SmtpJob jobTls(bool auth)
{
    SmtpJob j = job(auth);
    j.startTls = true;
    j.authPlain = false; // TLS: AUTH needs no plain permission
    return j;
}

static void expectSeen(const Server &sv, const std::vector<std::string> &want)
{
    TEST_ASSERT_EQUAL(want.size(), sv.seen.size());
    for (size_t i = 0; i < want.size(); i++)
    {
        TEST_ASSERT_EQUAL_STRING(want[i].c_str(), sv.seen[i].c_str());
    }
}

static void test_starttls_dialogue(void)
{
    // EHLO -> STARTTLS -> 220 -> handshake -> EHLO again -> AUTH (the
    // capabilities after TLS count) -> mail
    Server sv;
    sv.replies = {"220 relay ESMTP", "250-relay\n250-STARTTLS\n250 8BITMIME", "220 2.0.0 ready to start TLS",
                  "250-relay\n250 AUTH PLAIN", "235 ok", "250 ok", "250 ok", "250 ok", "354 go", "250 ok", "221 bye"};
    SmtpSession s;
    bool body;
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Delivered, (int)run(sv, jobTls(true), s, body));
    TEST_ASSERT_TRUE(s.tls());
    expectSeen(sv, {"EHLO gw.example.com", "STARTTLS", "<tls>", "EHLO gw.example.com",
                    "AUTH PLAIN AHNtc2d3AHMzY3JldCBwdw==", "MAIL FROM:<sms-gw@example.com>",
                    "RCPT TO:<ops@example.com>", "RCPT TO:<it@example.com>", "DATA", "<body>", "QUIT"});
    // AUTH offered only before TLS (a downgrade trick): after TLS none -> permanent, no password sent
    Server sv2;
    sv2.replies = {"220 relay", "250-relay\n250-AUTH PLAIN\n250 STARTTLS", "220 go", "250 relay", "221 bye"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Permanent, (int)run(sv2, jobTls(true), s, body));
    for (const auto &l : sv2.seen)
    {
        TEST_ASSERT_NULL(strstr(l.c_str(), "AUTH"));
    }
}

static void test_starttls_required(void)
{
    SmtpSession s;
    bool body;
    // not offered: fails, never continues in plain (no MAIL FROM, no AUTH)
    Server no;
    no.replies = {"220 relay", "250-relay\n250 AUTH PLAIN", "221 bye"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Permanent, (int)run(no, jobTls(true), s, body));
    expectSeen(no, {"EHLO gw.example.com", "QUIT"});
    TEST_ASSERT_NOT_NULL(strstr(s.failText(), "STARTTLS"));
    TEST_ASSERT_TRUE(sessionStep(s.failStep())); // the channel's failure: retried, the mail kept
    TEST_ASSERT_FALSE(giveUpMail(s.outcome(), s.failStep(), false));
    // EHLO refused: no HELO fallback with STARTTLS
    Server ehlo;
    ehlo.replies = {"220 relay", "502 no", "221 bye"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Permanent, (int)run(ehlo, jobTls(false), s, body));
    expectSeen(ehlo, {"EHLO gw.example.com", "QUIT"});
    // STARTTLS refused (454 / 5xx)
    Server r4;
    r4.replies = {"220 relay", "250 STARTTLS", "454 4.7.0 TLS not available", "221 bye"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Temporary, (int)run(r4, jobTls(false), s, body));
    expectSeen(r4, {"EHLO gw.example.com", "STARTTLS", "QUIT"});
    // the handshake fails: temporary, nothing after it
    Server hs;
    hs.failTls = true;
    hs.replies = {"220 relay", "250 STARTTLS", "220 go"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Temporary, (int)run(hs, jobTls(false), s, body));
    expectSeen(hs, {"EHLO gw.example.com", "STARTTLS", "<tls>"});
    // the capability is a whole token only
    SmtpReply r;
    r.reset();
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::Done, (int)feed(r, "250 STARTTLSX"));
    TEST_ASSERT_FALSE(r.startTls());
    r.reset();
    TEST_ASSERT_EQUAL((int)SmtpReply::Feed::Done, (int)feed(r, "250 starttls"));
    TEST_ASSERT_TRUE(r.startTls());
}

static void test_smtps_and_auth_without_tls(void)
{
    SmtpSession s;
    bool body;
    // SMTPS: the connection is TLS from the start; AUTH allowed
    SmtpJob j = job(true);
    j.tls = true;
    j.authPlain = false;
    Server sv;
    sv.replies = {"220 relay", "250 AUTH PLAIN", "235 ok", "250 ok", "250 ok", "250 ok", "354 go", "250 ok",
                  "221 bye"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Delivered, (int)run(sv, j, s, body));
    // plain with AUTH not allowed: refused before the password goes out
    SmtpJob p = job(true);
    p.authPlain = false;
    Server pl;
    pl.replies = {"220 relay", "250 AUTH PLAIN LOGIN", "221 bye"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Permanent, (int)run(pl, p, s, body));
    expectSeen(pl, {"EHLO gw.example.com", "QUIT"});
    TEST_ASSERT_NOT_NULL(strstr(s.failText(), "AUTH without TLS"));
}

static void test_dialogue_plain(void)
{
    Server sv;
    sv.replies = {"220 relay ESMTP", "250-relay\n250 8BITMIME", "250 ok", "250 ok", "251 forwarded", "354 go on",
                  "250 queued as 42", "221 bye"};
    SmtpSession s;
    bool body;
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Delivered, (int)run(sv, job(false), s, body));
    TEST_ASSERT_TRUE(body);
    const std::vector<std::string> want = {"EHLO gw.example.com", "MAIL FROM:<sms-gw@example.com>",
                                           "RCPT TO:<ops@example.com>", "RCPT TO:<it@example.com>", "DATA",
                                           "<body>", "QUIT"};
    TEST_ASSERT_EQUAL(want.size(), sv.seen.size());
    for (size_t i = 0; i < want.size(); i++)
    {
        TEST_ASSERT_EQUAL_STRING(want[i].c_str(), sv.seen[i].c_str());
    }
    TEST_ASSERT_EQUAL(2, s.accepted());
}

static void test_dialogue_auth_plain_and_login(void)
{
    Server sv;
    sv.replies = {"220 relay", "250-relay\n250-AUTH PLAIN LOGIN\n250 OK", "235 2.7.0 ok", "250 ok", "250 ok",
                  "250 ok", "354 go", "250 ok", "221 bye"};
    SmtpSession s;
    bool body;
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Delivered, (int)run(sv, job(true), s, body));
    // base64("\0smsgw\0s3cret pw")
    TEST_ASSERT_EQUAL_STRING("AUTH PLAIN AHNtc2d3AHMzY3JldCBwdw==", sv.seen[1].c_str());

    Server lg;
    lg.replies = {"220 relay", "250-relay\n250 AUTH LOGIN", "334 VXNlcm5hbWU6", "334 UGFzc3dvcmQ6", "235 ok",
                  "250 ok", "250 ok", "250 ok", "354 go", "250 ok", "221 bye"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Delivered, (int)run(lg, job(true), s, body));
    TEST_ASSERT_EQUAL_STRING("AUTH LOGIN", lg.seen[1].c_str());
    TEST_ASSERT_EQUAL_STRING("c21zZ3c=", lg.seen[2].c_str());     // smsgw
    TEST_ASSERT_EQUAL_STRING("czNjcmV0IHB3", lg.seen[3].c_str()); // s3cret pw

    // AUTH wanted, none offered: permanent, nothing sent
    Server no;
    no.replies = {"220 relay", "250 relay", "221 bye"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Permanent, (int)run(no, job(true), s, body));
    TEST_ASSERT_FALSE(body);
    TEST_ASSERT_EQUAL_STRING("QUIT", no.seen.back().c_str());
    // wrong password: 535 permanent; the password never in the error text
    Server bad;
    bad.replies = {"220 relay", "250 AUTH PLAIN", "535 5.7.8 authentication failed", "221 bye"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Permanent, (int)run(bad, job(true), s, body));
    TEST_ASSERT_EQUAL(535, s.failCode());
    TEST_ASSERT_NULL(strstr(s.failText(), "s3cret"));
}

static void test_dialogue_helo_fallback(void)
{
    Server sv;
    sv.replies = {"220 old relay", "502 command not implemented", "250 hello", "250 ok", "250 ok", "250 ok",
                  "354 go", "250 ok", "221 bye"};
    SmtpSession s;
    bool body;
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Delivered, (int)run(sv, job(false), s, body));
    TEST_ASSERT_EQUAL_STRING("HELO gw.example.com", sv.seen[1].c_str());
}

// A 4xx / 5xx at each step: temporary / permanent, QUIT sent (but after a
// refused greeting), the message never sent before DATA's 354
static void test_dialogue_errors_at_every_step(void)
{
    const std::vector<std::string> ok = {"220 r", "250 r", "250 ok", "250 ok", "250 ok", "354 go", "250 ok"};
    for (size_t step = 0; step < ok.size(); step++)
    {
        for (int cls = 4; cls <= 5; cls++)
        {
            Server sv;
            sv.replies.assign(ok.begin(), ok.begin() + (long)step);
            sv.replies.push_back(std::to_string(cls) + "51 trouble");
            sv.replies.push_back("221 bye");
            SmtpSession s;
            bool body;
            const SmtpSession::Outcome o = run(sv, job(false), s, body);
            if (cls == 5 && (step == 1 || step == 3 || step == 4))
            {
                // EHLO refused: HELO is tried; one of two recipients refused:
                // the other still gets it (test_dialogue_helo_fallback,
                // test_dialogue_recipients)
                continue;
            }
            TEST_ASSERT_EQUAL_MESSAGE(cls == 4 ? (int)SmtpSession::Outcome::Temporary
                                               : (int)SmtpSession::Outcome::Permanent,
                                      (int)o, std::to_string(step).c_str());
            TEST_ASSERT_EQUAL(cls * 100 + 51, s.failCode());
            TEST_ASSERT_EQUAL(step == 6, body); // the message only after 354
            if (step > 0)
            {
                TEST_ASSERT_EQUAL_STRING("QUIT", sv.seen.back().c_str());
            }
        }
    }
}

static void test_dialogue_recipients(void)
{
    // one refused (5xx), one accepted: delivered to the one, counted
    Server sv;
    sv.replies = {"220 r", "250 r", "250 ok", "550 no such user", "250 ok", "354 go", "250 ok", "221 bye"};
    SmtpSession s;
    bool body;
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Delivered, (int)run(sv, job(false), s, body));
    TEST_ASSERT_EQUAL(1, s.accepted());
    TEST_ASSERT_EQUAL(1, s.rejected());
    TEST_ASSERT_EQUAL(550, s.failCode());
    // both refused: permanent, no DATA
    Server all;
    all.replies = {"220 r", "250 r", "250 ok", "550 no", "553 no", "221 bye"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Permanent, (int)run(all, job(false), s, body));
    TEST_ASSERT_FALSE(body);
    TEST_ASSERT_EQUAL_STRING("QUIT", all.seen.back().c_str());
    // a 4xx for the second: the whole attempt later (no DATA: nobody got it)
    Server tmp;
    tmp.replies = {"220 r", "250 r", "250 ok", "250 ok", "450 mailbox busy", "221 bye"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Temporary, (int)run(tmp, job(false), s, body));
    TEST_ASSERT_FALSE(body);
}

static void test_dialogue_io_errors(void)
{
    // the server goes away after EHLO / a malformed reply: temporary
    Server sv;
    sv.replies = {"220 r", "250 r"};
    SmtpSession s;
    bool body;
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Temporary, (int)run(sv, job(false), s, body));
    Server mal;
    mal.replies = {"220 r", "250-r\n2x0 broken"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Temporary, (int)run(mal, job(false), s, body));
    // a refused greeting: closed without QUIT
    Server g;
    g.replies = {"554 go away"};
    TEST_ASSERT_EQUAL((int)SmtpSession::Outcome::Permanent, (int)run(g, job(false), s, body));
    TEST_ASSERT_TRUE(g.seen.empty());
}

// --- MIME ----------------------------------------------------------------------------------------

static std::string unb64(const std::string &in)
{
    std::string out;
    uint32_t v = 0;
    int bits = 0;
    for (char c : in)
    {
        int d;
        if (c >= 'A' && c <= 'Z')
            d = c - 'A';
        else if (c >= 'a' && c <= 'z')
            d = c - 'a' + 26;
        else if (c >= '0' && c <= '9')
            d = c - '0' + 52;
        else if (c == '+')
            d = 62;
        else if (c == '/')
            d = 63;
        else
            continue;
        v = v << 6 | (uint32_t)d;
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            out += (char)((v >> bits) & 0xFF);
        }
    }
    return out;
}

static std::string unqp(const std::string &in)
{
    std::string out;
    for (size_t i = 0; i < in.size(); i++)
    {
        if (in[i] == '=' && i + 2 < in.size() && in[i + 1] == '\r' && in[i + 2] == '\n')
        {
            i += 2; // soft break
            continue;
        }
        if (in[i] == '=' && i + 2 < in.size())
        {
            out += (char)std::stoi(in.substr(i + 1, 2), nullptr, 16);
            i += 2;
            continue;
        }
        out += in[i];
    }
    return out;
}

static void checkLines(const std::string &m, size_t max)
{
    size_t start = 0;
    for (size_t i = 0; i < m.size(); i++)
    {
        if (m[i] == '\n')
        {
            TEST_ASSERT_TRUE_MESSAGE(i > 0 && m[i - 1] == '\r', "a bare LF");
            TEST_ASSERT_TRUE_MESSAGE(i - 1 - start <= max, "line too long");
            start = i + 1;
        }
        if (m[i] == '\r')
        {
            TEST_ASSERT_TRUE_MESSAGE(i + 1 < m.size() && m[i + 1] == '\n', "a bare CR");
        }
    }
}

static void test_base64(void)
{
    char b[64];
    Out o(b, sizeof(b));
    base64(o, (const uint8_t *)"", 0);
    TEST_ASSERT_EQUAL_STRING("", b);
    const char *vec[][2] = {{"f", "Zg=="}, {"fo", "Zm8="}, {"foo", "Zm9v"}, {"foob", "Zm9vYg=="},
                            {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"}};
    for (auto &v : vec)
    {
        Out x(b, sizeof(b));
        base64(x, (const uint8_t *)v[0], strlen(v[0]));
        TEST_ASSERT_EQUAL_STRING(v[1], b);
    }
    char big[1024];
    std::string text(300, 'a');
    text += "\nline two\r\nline three";
    Out y(big, sizeof(big));
    base64Body(y, text.data(), text.size());
    TEST_ASSERT_TRUE(y.ok());
    checkLines(big, 76);
    std::string want(300, 'a');
    want += "\r\nline two\r\nline three";
    TEST_ASSERT_EQUAL_STRING(want.c_str(), unb64(big).c_str());
    // the buffer full: ok() false, never a partial line
    char small[20];
    Out z(small, sizeof(small));
    base64Body(z, text.data(), text.size());
    TEST_ASSERT_FALSE(z.ok());
}

static void test_quoted_printable(void)
{
    char b[2048];
    const std::string t = "P\xc5\x99\xc3\xadli\xc5\xa1 \xc5\xbelu\xc5\xa5ou\xc4\x8dk\xc3\xbd k\xc5\xaf\xc5\x88 = "
                          "\xf0\x9f\x98\x80\n.dot line\ntrailing space \n" +
                          std::string(200, 'x') + "\n.";
    Out o(b, sizeof(b));
    quotedPrintable(o, t.data(), t.size());
    TEST_ASSERT_TRUE(o.ok());
    const std::string q = b;
    checkLines(q, 76);
    // decodes back (LF -> CRLF)
    std::string want;
    for (char c : t)
    {
        if (c == '\n')
            want += "\r\n";
        else
            want += c;
    }
    want += "\r\n";
    TEST_ASSERT_EQUAL_STRING(want.c_str(), unqp(q).c_str());
    // no line starts with "." (dot-stuffing never touches the body); "=" and 8-bit encoded
    TEST_ASSERT_EQUAL(std::string::npos, q.find("\r\n."));
    TEST_ASSERT_TRUE(q[0] != '.');
    TEST_ASSERT_NOT_EQUAL(std::string::npos, q.find("=3D"));
    TEST_ASSERT_NOT_EQUAL(std::string::npos, q.find("space=20\r\n")); // trailing white space
    for (unsigned char c : q)
    {
        TEST_ASSERT_TRUE(c < 0x80);
    }
}

static void test_subject_encoding(void)
{
    char b[512];
    Out o(b, sizeof(b));
    headerText(o, "Subject", "Plain ASCII subject");
    TEST_ASSERT_EQUAL_STRING("Subject: Plain ASCII subject\r\n", b);
    const std::string cz = "SMS od +420700000001: \xc5\xbelu\xc5\xa5ou\xc4\x8dk\xc3\xbd k\xc5\xaf\xc5\x88 "
                           "\xc3\xbap\xc4\x9bl \xc4\x8f\xc3\xa1" "belsk\xc3\xa9 \xc3\xb3" "dy \xf0\x9f\x98\x80\xf0\x9f\x98\x80";
    Out x(b, sizeof(b));
    headerText(x, "Subject", cz.c_str());
    const std::string h = b;
    checkLines(h, 78);
    // decode every encoded word (the folding white space between words is not content)
    std::string dec;
    size_t p = 0;
    while ((p = h.find("=?UTF-8?B?", p)) != std::string::npos)
    {
        const size_t e = h.find("?=", p + 10);
        TEST_ASSERT_TRUE(e != std::string::npos);
        TEST_ASSERT_TRUE(e + 2 - p <= 75); // RFC 2047: a word is at most 75 characters
        dec += unb64(h.substr(p + 10, e - p - 10));
        p = e + 2;
    }
    TEST_ASSERT_EQUAL_STRING(cz.c_str(), dec.c_str());
    // something that looks like an encoded word is encoded too
    Out y(b, sizeof(b));
    headerText(y, "Subject", "=?UTF-8?B?x?=");
    TEST_ASSERT_EQUAL(0, strncmp(b, "Subject: =?UTF-8?B?", 19));
}

static void test_dot_stuffing(void)
{
    char b[64] = ".a\r\n..b\r\nc.\r\n.";
    const size_t n = dotStuff(b, strlen(b), sizeof(b));
    TEST_ASSERT_EQUAL_STRING("..a\r\n...b\r\nc.\r\n..", b);
    TEST_ASSERT_EQUAL(strlen(b), n);
    char t[6] = ".\r\n.";
    TEST_ASSERT_EQUAL(0, dotStuff(t, 4, 6)); // would not fit
}

// --- the composed mail -----------------------------------------------------------------------------

static void test_compose_mail(void)
{
    const char *rc[] = {"ops@example.com", "it@example.com"};
    MailMeta m;
    m.from = "sms-gw@example.com";
    m.rcpt = rc;
    m.rcptCount = 2;
    char subject[200];
    expandSubject("SMS {event} from {from} #{id} on {gateway}", "sms.received", "+420700000001", 42,
                  "gw.example.com", subject, sizeof(subject));
    TEST_ASSERT_EQUAL_STRING("SMS sms.received from +420700000001 #42 on gw.example.com", subject);
    m.subject = subject;
    m.date = 1764064800; // 2025-11-25 10:00:00 UTC
    m.event = "sms.received";
    m.eventId = 7;
    m.instance = 0x0123456789abcdefULL;
    m.uniq = 99;
    m.domain = "gw.example.com";
    // An SMS trying to inject a header and to end the DATA phase
    const std::string body = "From: +420700000001\n\nHello\r\n.\r\nMAIL FROM:<x@y>\r\nBcc: evil@x.y\n.\n"
                             "P\xc5\x99\xc3\xadli\xc5\xa1 \xc5\xbelu\xc5\xa5ou\xc4\x8dk\xc3\xbd \xf0\x9f\x98\x80";
    char out[4096];
    Out o(out, sizeof(out));
    TEST_ASSERT_TRUE(composeMail(m, body.data(), body.size(), o));
    const std::string mail = out;
    checkLines(mail, 78);
    TEST_ASSERT_EQUAL(0, mail.find("Date: Tue, 25 Nov 2025 10:00:00 +0000\r\n"));
    TEST_ASSERT_NOT_EQUAL(std::string::npos, mail.find("\r\nTo: ops@example.com,\r\n it@example.com\r\n"));
    TEST_ASSERT_NOT_EQUAL(std::string::npos, mail.find("\r\nMessage-ID: <ev7.0123456789abcdef.99@gw.example.com>\r\n"));
    TEST_ASSERT_NOT_EQUAL(std::string::npos, mail.find("Content-Type: text/plain; charset=UTF-8\r\n"));
    const size_t hdrEnd = mail.find("\r\n\r\n");
    TEST_ASSERT_TRUE(hdrEnd != std::string::npos);
    const std::string headers = mail.substr(0, hdrEnd + 2);
    TEST_ASSERT_EQUAL(std::string::npos, headers.find("Bcc"));
    TEST_ASSERT_EQUAL(std::string::npos, headers.find("evil"));
    // no line of the whole message is a lone "." (the DATA end) or starts with an unstuffed "."
    TEST_ASSERT_EQUAL(std::string::npos, mail.find("\r\n.\r\n"));
    // the body decodes back to the text (CRLF lines)
    const std::string enc = mail.substr(hdrEnd + 4);
    const bool b64 = mail.find("Content-Transfer-Encoding: base64") != std::string::npos;
    std::string dec = b64 ? unb64(enc) : unqp(enc);
    std::string want;
    for (size_t i = 0; i < body.size(); i++)
    {
        if (body[i] == '\r')
            continue;
        if (body[i] == '\n')
            want += "\r\n";
        else
            want += body[i];
    }
    if (!b64)
    {
        want += "\r\n";
    }
    else
    {
        // base64 keeps exactly the text
    }
    TEST_ASSERT_EQUAL_STRING(want.c_str(), dec.c_str());
    // No clock: no Date header
    m.date = 0;
    Out p(out, sizeof(out));
    TEST_ASSERT_TRUE(composeMail(m, body.data(), body.size(), p));
    TEST_ASSERT_EQUAL(0, std::string(out).find("From: "));
    // Too small: refused, the caller shortens the body
    char tiny[300];
    Out q(tiny, sizeof(tiny));
    TEST_ASSERT_FALSE(composeMail(m, body.data(), body.size(), q));
}

static void test_mostly_non_ascii_goes_base64(void)
{
    const char *rc[] = {"a@b.c"};
    MailMeta m;
    m.from = "x@b.c";
    m.rcpt = rc;
    m.rcptCount = 1;
    m.subject = "s";
    m.domain = "gw";
    std::string body;
    for (int i = 0; i < 100; i++)
    {
        body += "\xd0\x9f\xd1\x80\xd0\xb8"; // Cyrillic: every byte non-ASCII
    }
    char out[4096];
    Out o(out, sizeof(out));
    TEST_ASSERT_TRUE(composeMail(m, body.data(), body.size(), o));
    TEST_ASSERT_NOT_EQUAL(std::string::npos, std::string(out).find("Content-Transfer-Encoding: base64"));
    std::string ascii(300, 'a');
    Out p(out, sizeof(out));
    TEST_ASSERT_TRUE(composeMail(m, ascii.data(), ascii.size(), p));
    TEST_ASSERT_NOT_EQUAL(std::string::npos, std::string(out).find("Content-Transfer-Encoding: quoted-printable"));
}

static void test_utf8_cut_and_subject_placeholders(void)
{
    const char *t = "a\xc5\xbe\xf0\x9f\x98\x80";
    TEST_ASSERT_EQUAL(1, utf8Cut(t, strlen(t), 2));
    TEST_ASSERT_EQUAL(3, utf8Cut(t, strlen(t), 3));
    TEST_ASSERT_EQUAL(3, utf8Cut(t, strlen(t), 6));
    TEST_ASSERT_EQUAL(7, utf8Cut(t, strlen(t), 7));
    char s[40];
    expandSubject("", "modem.down", "", 0, "gw", s, sizeof(s));
    TEST_ASSERT_EQUAL_STRING("[SMS gateway] modem.down", s); // the default, empty {from} collapsed
    expandSubject("{from}\x01" "x", "e", "a\r\nb", 0, "gw", s, sizeof(s));
    TEST_ASSERT_NULL(strchr(s, '\r'));
    TEST_ASSERT_NULL(strchr(s, '\n'));
    char tiny[6];
    expandSubject("\xc5\xbe\xc5\xbe\xc5\xbe", "e", "", 0, "gw", tiny, sizeof(tiny));
    TEST_ASSERT_EQUAL_STRING("\xc5\xbe\xc5\xbe", tiny); // cut at a character
    char d[40];
    rfc5322Date(0, d, sizeof(d));
    TEST_ASSERT_EQUAL_STRING("Thu, 01 Jan 1970 00:00:00 +0000", d);
    rfc5322Date(1772323200, d, sizeof(d)); // 2026-03-01
    TEST_ASSERT_EQUAL_STRING("Sun, 01 Mar 2026 00:00:00 +0000", d);
}

// --- invalid / cut UTF-8 in the subject --------------------------------------------

static void test_subject_invalid_utf8(void)
{
    char out[64];
    // an alphanumeric sender with invalid bytes: U+FFFD, never a stray byte
    expandSubject("{from}", "e", "A\xC3" "B\xFF\xE2\x82", 0, "gw", out, sizeof(out));
    TEST_ASSERT_TRUE(cleanUtf8(out));
    TEST_ASSERT_EQUAL_STRING("A\xEF\xBF\xBD" "B\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD", out);
    // a value cut by the capacity: at a character, never inside one
    char small[8];
    expandSubject("{from}{from}", "e", "\xC3\x84\xC3\x84\xC3\x84", 0, "gw", small, sizeof(small));
    TEST_ASSERT_TRUE(cleanUtf8(small));
    TEST_ASSERT_EQUAL(6u, strlen(small));
    // a template ending in a truncated sequence: no read past its NUL
    expandSubject("x\xF0\x9F", "e", "", 0, "gw", out, sizeof(out));
    TEST_ASSERT_TRUE(cleanUtf8(out));
    // headerText of invalid / truncated input: no NUL encoded, nothing read past the end
    const char *bad[] = {"\xC3", "ab\xE2\x82", "\xF0\x9F\x98", "\xFF\xFE", "ok \xC3\x28"};
    for (const char *b : bad)
    {
        char h[256];
        Out o(h, sizeof(h));
        headerText(o, "Subject", b);
        TEST_ASSERT_TRUE(o.ok());
        std::string all = h;
        size_t p = 0;
        std::string dec;
        while ((p = all.find("=?UTF-8?B?", p)) != std::string::npos)
        {
            const size_t e = all.find("?=", p + 10);
            dec += unb64(all.substr(p + 10, e - p - 10));
            p = e + 2;
        }
        TEST_ASSERT_EQUAL_STRING(b, dec.c_str()); // exactly the bytes given, no NUL added
    }
}

// Random bytes (invalid UTF-8, controls, NULs cut short) through the subject,
// the header encoder and the composer - under ASan / UBSan: no over-read, the
// subject always well-formed, every line CRLF-terminated and short
static void test_fuzz_subject_and_mail(void)
{
    uint32_t seed = 20261125;
    auto rnd = [&seed]() {
        seed = seed * 1103515245u + 12345u;
        return (uint8_t)(seed >> 16);
    };
    for (int i = 0; i < 20000; i++)
    {
        char tpl[40], from[40], body[300];
        const size_t tl = rnd() % sizeof(tpl), fl = rnd() % sizeof(from), bl = (size_t)(rnd()) + (rnd() % 45);
        for (size_t k = 0; k < tl; k++)
        {
            tpl[k] = (char)(rnd() | 1);
        }
        tpl[tl] = '\0';
        if (tl > 6 && rnd() % 2)
        {
            memcpy(tpl, "{from}", 6);
        }
        for (size_t k = 0; k < fl; k++)
        {
            from[k] = (char)(rnd() | 1);
        }
        from[fl] = '\0';
        for (size_t k = 0; k < bl && k < sizeof(body); k++)
        {
            body[k] = (char)rnd();
        }
        char subject[SUBJECT_MAX + 64];
        expandSubject(tpl, "sms.received", from, i, "gw", subject, sizeof(subject));
        TEST_ASSERT_TRUE(cleanUtf8(subject));
        const char *rc[] = {"a@b.c"};
        MailMeta m;
        m.from = "x@b.c";
        m.rcpt = rc;
        m.rcptCount = 1;
        m.subject = subject;
        m.domain = "gw";
        m.date = 1764064800;
        static char out[4096];
        Out o(out, sizeof(out));
        if (composeMail(m, body, bl < sizeof(body) ? bl : sizeof(body), o))
        {
            const std::string mail(out, o.size());
            checkLines(mail, 78);
            TEST_ASSERT_EQUAL(std::string::npos, mail.find("\r\n.\r\n"));
        }
    }
}

// Give-up rule of a failed mail (an event's or the summary mail, M6)
static void test_give_up_rule(void)
{
    using S = Notify::SmtpSession::Step;
    using O = Notify::SmtpSession::Outcome;
    // 5xx for the mail: given up at once
    TEST_ASSERT_TRUE(Notify::giveUpMail(O::Permanent, S::Rcpt, false));
    TEST_ASSERT_TRUE(Notify::giveUpMail(O::Permanent, S::Data, false));
    TEST_ASSERT_TRUE(Notify::giveUpMail(O::Permanent, S::Body, false));
    // 5xx of the session (greeting, EHLO, AUTH, MAIL FROM): the channel's - retried
    for (S st : {S::Greeting, S::Ehlo, S::Helo, S::AuthPlain, S::AuthLogin, S::AuthLoginUser, S::AuthLoginPass,
                 S::MailFrom})
    {
        TEST_ASSERT_FALSE(Notify::giveUpMail(O::Permanent, st, false));
        TEST_ASSERT_TRUE(Notify::giveUpMail(O::Permanent, st, true)); // ... until 24 h
    }
    // 4xx / connection errors: retried until 24 h
    TEST_ASSERT_FALSE(Notify::giveUpMail(O::Temporary, S::Data, false));
    TEST_ASSERT_TRUE(Notify::giveUpMail(O::Temporary, S::Data, true));
    TEST_ASSERT_FALSE(Notify::giveUpMail(O::None, S::Greeting, false));
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_reply_single_and_multiline);
    RUN_TEST(test_reply_malformed);
    RUN_TEST(test_dialogue_plain);
    RUN_TEST(test_dialogue_auth_plain_and_login);
    RUN_TEST(test_dialogue_helo_fallback);
    RUN_TEST(test_dialogue_errors_at_every_step);
    RUN_TEST(test_dialogue_recipients);
    RUN_TEST(test_dialogue_io_errors);
    RUN_TEST(test_starttls_dialogue);
    RUN_TEST(test_starttls_required);
    RUN_TEST(test_smtps_and_auth_without_tls);
    RUN_TEST(test_base64);
    RUN_TEST(test_quoted_printable);
    RUN_TEST(test_subject_encoding);
    RUN_TEST(test_dot_stuffing);
    RUN_TEST(test_compose_mail);
    RUN_TEST(test_mostly_non_ascii_goes_base64);
    RUN_TEST(test_utf8_cut_and_subject_placeholders);
    RUN_TEST(test_subject_invalid_utf8);
    RUN_TEST(test_fuzz_subject_and_mail);
    RUN_TEST(test_give_up_rule);
    return UNITY_END();
}
