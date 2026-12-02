/**
 * SMS Gateway Pro
 *
 * JsonIn - the strict JSON reader of the REST API bodies (design 6.4).
 * Pure C++ (no Arduino, no heap), unit-tested natively (test/test_api_json).
 *
 * Zero-copy: strings are unescaped in place inside the request body (the
 * write job's buffer; an unescaped string is never longer than its
 * escaped form) and NUL-terminated where their closing quote was. The
 * parsed values go into a caller-given node table - the one "document" of
 * the API. The StoreTask places it in the shared render buffer (design
 * 7): a write job parses, validates and encodes first and the
 * buffer is free again before the job returns, so a read job (which
 * renders into the same buffer) never runs at the same time - both run
 * only in the one StoreTask, one job after the other.
 *
 * Stricter than ArduinoJson on purpose (ArduinoJson 6 merges a repeated
 * key into the last value, decodes a lone UTF-16 surrogate into garbage and
 * passes invalid UTF-8 through):
 * - the whole text must be valid UTF-8 (no overlong forms, no encoded
 *   surrogates, nothing above U+10FFFF); a byte order mark is refused;
 * - \u escapes: a surrogate pair is joined into one code point, a lone
 *   surrogate and \u0000 are errors (a NUL would cut the C string);
 * - control characters inside strings are errors (RFC 8259);
 * - a key repeated in one object is an error (Duplicate);
 * - nesting depth at most MAX_DEPTH, at most the table's node count;
 * - numbers follow the RFC 8259 grammar; integers that fit int64 are kept
 *   as integers (isInt), anything else (fraction, exponent, out of range)
 *   is a number that is not an integer;
 * - nothing but whitespace may follow the top-level value.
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
#include <cstring>

namespace Api
{
enum class JType : uint8_t
{
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
};

inline const char *jtypeName(JType t)
{
    switch (t)
    {
    case JType::Null:
        return "null";
    case JType::Bool:
        return "boolean";
    case JType::Number:
        return "number";
    case JType::String:
        return "string";
    case JType::Array:
        return "array";
    case JType::Object:
        return "object";
    }
    return "?";
}

enum class JErr : uint8_t
{
    None,
    Empty,     // no value at all
    Syntax,    // not JSON
    Utf8,      // invalid UTF-8 / a lone surrogate / \u0000 / a control character
    Depth,     // nested deeper than MAX_DEPTH
    TooMany,   // more values than the node table holds
    Duplicate, // a key twice in one object
    Trailing,  // something after the top-level value
};

inline const char *jerrText(JErr e)
{
    switch (e)
    {
    case JErr::None:
        return "ok";
    case JErr::Empty:
        return "the body is empty";
    case JErr::Syntax:
        return "the body is not valid JSON";
    case JErr::Utf8:
        return "invalid text in the body (UTF-8, a lone surrogate, \\u0000 or a control character)";
    case JErr::Depth:
        return "the body is nested too deeply";
    case JErr::TooMany:
        return "the body has too many values";
    case JErr::Duplicate:
        return "a key appears twice in one object";
    case JErr::Trailing:
        return "data after the JSON value";
    }
    return "?";
}

// One parsed value. Members of an object / elements of an array are
// linked by next (index, NONE = last), the container's first child is first
struct JNode
{
    static constexpr uint16_t NONE = 0xFFFF;
    JType type = JType::Null;
    bool boolean = false;
    bool isInt = false;   // Number: an integer within int64
    uint16_t first = NONE; // Array / Object
    uint16_t next = NONE;
    uint16_t count = 0;   // Array / Object: children
    uint16_t strLen = 0;  // String: bytes (UTF-8), without the NUL
    const char *key = nullptr; // member of an object: its name (NUL-terminated)
    const char *str = nullptr; // String: the value (NUL-terminated)
    int64_t num = 0;      // Number with isInt
};

class JsonDoc
{
public:
    static constexpr int MAX_DEPTH = 4;

    JsonDoc(JNode *nodes, size_t capacity) : n_(nodes), cap_(capacity > JNode::NONE ? JNode::NONE : capacity) {}

    // Parses buf[0..len) in place (buf is changed: unescaped strings).
    // errAt = byte offset of the error
    JErr parse(char *buf, size_t len, size_t *errAt = nullptr)
    {
        b_ = buf;
        len_ = len;
        pos_ = 0;
        used_ = 0;
        err_ = JErr::None;
        ws();
        if (pos_ >= len_)
        {
            return fail(JErr::Empty, errAt);
        }
        const uint16_t root = value(0);
        if (err_ == JErr::None)
        {
            ws();
            if (pos_ < len_)
            {
                err_ = JErr::Trailing;
            }
        }
        if (err_ != JErr::None || root == JNode::NONE)
        {
            return fail(err_ == JErr::None ? JErr::Syntax : err_, errAt);
        }
        return JErr::None;
    }

    const JNode *root() const { return used_ ? &n_[0] : nullptr; }
    const JNode *node(uint16_t i) const { return i < used_ ? &n_[i] : nullptr; }
    const JNode *firstChild(const JNode *c) const { return c ? node(c->first) : nullptr; }
    const JNode *nextSibling(const JNode *c) const { return c ? node(c->next) : nullptr; }
    // Member key of object o (nullptr = absent)
    const JNode *member(const JNode *o, const char *key) const
    {
        if (!o || o->type != JType::Object)
        {
            return nullptr;
        }
        for (const JNode *m = firstChild(o); m; m = nextSibling(m))
        {
            if (strcmp(m->key, key) == 0)
            {
                return m;
            }
        }
        return nullptr;
    }
    size_t used() const { return used_; }

private:
    JErr fail(JErr e, size_t *errAt)
    {
        if (errAt)
        {
            *errAt = pos_;
        }
        used_ = 0;
        return e;
    }

    void ws()
    {
        while (pos_ < len_ && (b_[pos_] == ' ' || b_[pos_] == '\t' || b_[pos_] == '\n' || b_[pos_] == '\r'))
        {
            pos_++;
        }
    }

    uint16_t alloc()
    {
        if (used_ >= cap_)
        {
            err_ = JErr::TooMany;
            return JNode::NONE;
        }
        n_[used_] = JNode();
        return (uint16_t)used_++;
    }

    bool lit(const char *w)
    {
        const size_t k = strlen(w);
        if (len_ - pos_ < k || memcmp(b_ + pos_, w, k) != 0)
        {
            err_ = JErr::Syntax;
            return false;
        }
        pos_ += k;
        return true;
    }

    uint16_t value(int depth)
    {
        if (pos_ >= len_)
        {
            err_ = JErr::Syntax;
            return JNode::NONE;
        }
        const char c = b_[pos_];
        if (c == '{' || c == '[')
        {
            if (depth >= MAX_DEPTH)
            {
                err_ = JErr::Depth;
                return JNode::NONE;
            }
            return c == '{' ? object(depth + 1) : array(depth + 1);
        }
        const uint16_t i = alloc();
        if (i == JNode::NONE)
        {
            return i;
        }
        JNode &v = n_[i];
        if (c == '"')
        {
            v.type = JType::String;
            const char *s = nullptr;
            size_t sl = 0;
            if (!string(s, sl))
            {
                return JNode::NONE;
            }
            n_[i].str = s;
            n_[i].strLen = (uint16_t)sl;
            return i;
        }
        if (c == 't' || c == 'f')
        {
            v.type = JType::Bool;
            v.boolean = c == 't';
            return lit(c == 't' ? "true" : "false") ? i : JNode::NONE;
        }
        if (c == 'n')
        {
            v.type = JType::Null;
            return lit("null") ? i : JNode::NONE;
        }
        if (c == '-' || (c >= '0' && c <= '9'))
        {
            v.type = JType::Number;
            return number(n_[i]) ? i : JNode::NONE;
        }
        err_ = JErr::Syntax;
        return JNode::NONE;
    }

    bool number(JNode &v)
    {
        bool neg = false;
        if (b_[pos_] == '-')
        {
            neg = true;
            pos_++;
        }
        if (pos_ >= len_ || b_[pos_] < '0' || b_[pos_] > '9')
        {
            err_ = JErr::Syntax;
            return false;
        }
        bool isInt = true;
        uint64_t mag = 0;
        const uint64_t limit = neg ? (uint64_t)INT64_MAX + 1 : (uint64_t)INT64_MAX;
        if (b_[pos_] == '0')
        {
            pos_++;
            if (pos_ < len_ && b_[pos_] >= '0' && b_[pos_] <= '9')
            {
                err_ = JErr::Syntax; // leading zero
                return false;
            }
        }
        else
        {
            while (pos_ < len_ && b_[pos_] >= '0' && b_[pos_] <= '9')
            {
                const uint64_t d = (uint64_t)(b_[pos_] - '0');
                if (mag > (limit - d) / 10)
                {
                    isInt = false; // out of range: still a valid number
                }
                else
                {
                    mag = mag * 10 + d;
                }
                pos_++;
            }
        }
        if (pos_ < len_ && b_[pos_] == '.')
        {
            pos_++;
            if (pos_ >= len_ || b_[pos_] < '0' || b_[pos_] > '9')
            {
                err_ = JErr::Syntax;
                return false;
            }
            while (pos_ < len_ && b_[pos_] >= '0' && b_[pos_] <= '9')
            {
                pos_++;
            }
            isInt = false;
        }
        if (pos_ < len_ && (b_[pos_] == 'e' || b_[pos_] == 'E'))
        {
            pos_++;
            if (pos_ < len_ && (b_[pos_] == '+' || b_[pos_] == '-'))
            {
                pos_++;
            }
            if (pos_ >= len_ || b_[pos_] < '0' || b_[pos_] > '9')
            {
                err_ = JErr::Syntax;
                return false;
            }
            while (pos_ < len_ && b_[pos_] >= '0' && b_[pos_] <= '9')
            {
                pos_++;
            }
            isInt = false;
        }
        v.isInt = isInt;
        if (isInt)
        {
            v.num = neg ? (mag == (uint64_t)INT64_MAX + 1 ? INT64_MIN : -(int64_t)mag) : (int64_t)mag;
        }
        return true;
    }

    static int hexDigit(char c)
    {
        return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
    }

    bool hex4(uint32_t &u)
    {
        if (len_ - pos_ < 4)
        {
            err_ = JErr::Syntax;
            return false;
        }
        u = 0;
        for (int k = 0; k < 4; k++)
        {
            const int d = hexDigit(b_[pos_ + k]);
            if (d < 0)
            {
                err_ = JErr::Syntax;
                return false;
            }
            u = u << 4 | (uint32_t)d;
        }
        pos_ += 4;
        return true;
    }

    // Raw UTF-8 sequence at pos_ (first byte >= 0x80): its length, 0 = invalid
    size_t utf8Seq() const
    {
        const uint8_t c = (uint8_t)b_[pos_];
        size_t n;
        uint32_t cp;
        if (c >= 0xC2 && c <= 0xDF)
        {
            n = 2;
            cp = c & 0x1F;
        }
        else if (c >= 0xE0 && c <= 0xEF)
        {
            n = 3;
            cp = c & 0x0F;
        }
        else if (c >= 0xF0 && c <= 0xF4)
        {
            n = 4;
            cp = c & 0x07;
        }
        else
        {
            return 0; // a continuation byte, an overlong lead (C0, C1) or F5..FF
        }
        if (len_ - pos_ < n)
        {
            return 0;
        }
        for (size_t k = 1; k < n; k++)
        {
            const uint8_t x = (uint8_t)b_[pos_ + k];
            if ((x & 0xC0) != 0x80)
            {
                return 0;
            }
            cp = cp << 6 | (x & 0x3F);
        }
        if ((n == 3 && cp < 0x800) || (n == 4 && cp < 0x10000) || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
        {
            return 0;
        }
        return n;
    }

    // At the opening quote; out = start of the unescaped text (in place)
    bool string(const char *&out, size_t &outLen)
    {
        pos_++; // the quote
        size_t w = pos_;
        out = b_ + pos_;
        for (;;)
        {
            if (pos_ >= len_)
            {
                err_ = JErr::Syntax;
                return false;
            }
            const uint8_t c = (uint8_t)b_[pos_];
            if (c == '"')
            {
                outLen = w - (size_t)(out - b_);
                b_[w] = '\0'; // w <= pos_: at most the closing quote
                pos_++;
                return true;
            }
            if (c < 0x20)
            {
                err_ = JErr::Utf8;
                return false;
            }
            if (c >= 0x80)
            {
                const size_t n = utf8Seq();
                if (!n)
                {
                    err_ = JErr::Utf8;
                    return false;
                }
                memmove(b_ + w, b_ + pos_, n);
                w += n;
                pos_ += n;
                continue;
            }
            if (c != '\\')
            {
                b_[w++] = (char)c;
                pos_++;
                continue;
            }
            pos_++;
            if (pos_ >= len_)
            {
                err_ = JErr::Syntax;
                return false;
            }
            const char e = b_[pos_++];
            char lit = 0;
            switch (e)
            {
            case '"':
                lit = '"';
                break;
            case '\\':
                lit = '\\';
                break;
            case '/':
                lit = '/';
                break;
            case 'b':
                lit = '\b';
                break;
            case 'f':
                lit = '\f';
                break;
            case 'n':
                lit = '\n';
                break;
            case 'r':
                lit = '\r';
                break;
            case 't':
                lit = '\t';
                break;
            case 'u':
            {
                uint32_t u = 0;
                if (!hex4(u))
                {
                    return false;
                }
                if (u >= 0xDC00 && u <= 0xDFFF)
                {
                    err_ = JErr::Utf8; // a low surrogate first
                    return false;
                }
                if (u >= 0xD800 && u <= 0xDBFF)
                {
                    uint32_t lo = 0;
                    if (len_ - pos_ < 2 || b_[pos_] != '\\' || b_[pos_ + 1] != 'u')
                    {
                        err_ = JErr::Utf8; // a lone high surrogate
                        return false;
                    }
                    pos_ += 2;
                    if (!hex4(lo))
                    {
                        return false;
                    }
                    if (lo < 0xDC00 || lo > 0xDFFF)
                    {
                        err_ = JErr::Utf8;
                        return false;
                    }
                    u = 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00);
                }
                if (u == 0)
                {
                    err_ = JErr::Utf8;
                    return false;
                }
                // UTF-8 of u: at most 4 bytes, the escape had at least 6 (12 for a pair)
                uint8_t t[4];
                size_t k;
                if (u < 0x80)
                {
                    t[0] = (uint8_t)u;
                    k = 1;
                }
                else if (u < 0x800)
                {
                    t[0] = (uint8_t)(0xC0 | u >> 6);
                    t[1] = (uint8_t)(0x80 | (u & 0x3F));
                    k = 2;
                }
                else if (u < 0x10000)
                {
                    t[0] = (uint8_t)(0xE0 | u >> 12);
                    t[1] = (uint8_t)(0x80 | ((u >> 6) & 0x3F));
                    t[2] = (uint8_t)(0x80 | (u & 0x3F));
                    k = 3;
                }
                else
                {
                    t[0] = (uint8_t)(0xF0 | u >> 18);
                    t[1] = (uint8_t)(0x80 | ((u >> 12) & 0x3F));
                    t[2] = (uint8_t)(0x80 | ((u >> 6) & 0x3F));
                    t[3] = (uint8_t)(0x80 | (u & 0x3F));
                    k = 4;
                }
                memcpy(b_ + w, t, k);
                w += k;
                continue;
            }
            default:
                err_ = JErr::Syntax;
                return false;
            }
            b_[w++] = lit;
        }
    }

    uint16_t object(int depth)
    {
        const uint16_t i = alloc();
        if (i == JNode::NONE)
        {
            return i;
        }
        n_[i].type = JType::Object;
        pos_++; // {
        ws();
        if (pos_ < len_ && b_[pos_] == '}')
        {
            pos_++;
            return i;
        }
        uint16_t last = JNode::NONE;
        for (;;)
        {
            ws();
            if (pos_ >= len_ || b_[pos_] != '"')
            {
                err_ = JErr::Syntax;
                return JNode::NONE;
            }
            const char *key = nullptr;
            size_t kl = 0;
            if (!string(key, kl))
            {
                return JNode::NONE;
            }
            for (uint16_t m = n_[i].first; m != JNode::NONE; m = n_[m].next)
            {
                if (strcmp(n_[m].key, key) == 0)
                {
                    err_ = JErr::Duplicate;
                    return JNode::NONE;
                }
            }
            ws();
            if (pos_ >= len_ || b_[pos_] != ':')
            {
                err_ = JErr::Syntax;
                return JNode::NONE;
            }
            pos_++;
            ws();
            const uint16_t v = value(depth);
            if (v == JNode::NONE)
            {
                return JNode::NONE;
            }
            n_[v].key = key;
            if (last == JNode::NONE)
            {
                n_[i].first = v;
            }
            else
            {
                n_[last].next = v;
            }
            last = v;
            n_[i].count++;
            ws();
            if (pos_ < len_ && b_[pos_] == ',')
            {
                pos_++;
                continue;
            }
            if (pos_ < len_ && b_[pos_] == '}')
            {
                pos_++;
                return i;
            }
            err_ = JErr::Syntax;
            return JNode::NONE;
        }
    }

    uint16_t array(int depth)
    {
        const uint16_t i = alloc();
        if (i == JNode::NONE)
        {
            return i;
        }
        n_[i].type = JType::Array;
        pos_++; // [
        ws();
        if (pos_ < len_ && b_[pos_] == ']')
        {
            pos_++;
            return i;
        }
        uint16_t last = JNode::NONE;
        for (;;)
        {
            ws();
            const uint16_t v = value(depth);
            if (v == JNode::NONE)
            {
                return JNode::NONE;
            }
            if (last == JNode::NONE)
            {
                n_[i].first = v;
            }
            else
            {
                n_[last].next = v;
            }
            last = v;
            n_[i].count++;
            ws();
            if (pos_ < len_ && b_[pos_] == ',')
            {
                pos_++;
                continue;
            }
            if (pos_ < len_ && b_[pos_] == ']')
            {
                pos_++;
                return i;
            }
            err_ = JErr::Syntax;
            return JNode::NONE;
        }
    }

    JNode *n_;
    size_t cap_;
    char *b_ = nullptr;
    size_t len_ = 0;
    size_t pos_ = 0;
    size_t used_ = 0;
    JErr err_ = JErr::None;
};
} // namespace Api
