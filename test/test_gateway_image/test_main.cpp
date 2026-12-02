/**
 * SMS Gateway Pro - native tests for Update/GatewayImage.h (firmware
 * stream classification, activation, confirmation, validation, boot record).
 * Fixtures: the signed synthetic image of test_sigverify (throwaway test
 * key, public part only), incl. blocks of the expLORA format (kind 1,
 * target 1) that must be refused.
 */

#include <unity.h>
#include <cstring>
#include <string>
#include <vector>

#include "../../src/Security/SigVerify.cpp"
#include "../../src/Security/Sha256.h"
#include "../../src/Update/GatewayImage.h"
#include "../../src/version.h"
#include "../test_sigverify/fixtures.h"

using namespace GatewayImage;

// The firmware passes its own version marker text (Security/VersionMarker.h)
static const char MARK[] = "SMSGW_FW_VERSION=";
static const size_t MARK_LEN = sizeof(MARK) - 1;

void setUp(void) {}
void tearDown(void) {}

static ReleaseKeys::Key keys[1];

static void initKeys()
{
    keys[0].keyId = TEST_KEY_ID;
    memcpy(keys[0].point, TEST_KEY_POINT, sizeof(TEST_KEY_POINT));
}

static std::vector<uint8_t> signedFile()
{
    return std::vector<uint8_t>(GW_SIGNED, GW_SIGNED + sizeof(GW_SIGNED));
}

static std::vector<uint8_t> payload()
{
    return std::vector<uint8_t>(GW_SIGNED, GW_SIGNED + sizeof(GW_SIGNED) - SigBlock::SIZE);
}

static void sha(const std::vector<uint8_t> &d, size_t len, uint8_t out[32])
{
    Sha256 h;
    h.update(d.data(), len);
    TEST_ASSERT_TRUE(h.finish(out));
}

// Feeds the file in pieces of `chunk` bytes (0 = one piece; a list of cut
// points otherwise)
static Outcome run(const std::vector<uint8_t> &f, size_t chunk, uint64_t announced = 0,
                   uint32_t target = SigBlock::TARGET_GATEWAY_PRO, const ReleaseKeys::Key *k = keys, size_t n = 1)
{
    Sha256 h;
    Stream<Sha256> s(MARK, MARK_LEN);
    size_t off = 0;
    while (off < f.size())
    {
        size_t len = chunk == 0 ? f.size() - off : std::min(chunk, f.size() - off);
        s.feed(f.data() + off, len, h);
        off += len;
    }
    TEST_ASSERT_EQUAL_UINT64(f.size(), s.total());
    return s.finish(h, announced, target, k, n);
}

static void test_verified_every_chunking(void)
{
    const std::vector<uint8_t> f = signedFile();
    uint8_t want[32];
    sha(f, f.size() - SigBlock::SIZE, want);
    for (size_t chunk = 0; chunk <= f.size(); chunk += (chunk < 300 ? 1 : 37))
    {
        Outcome o = run(f, chunk);
        TEST_ASSERT_EQUAL_MESSAGE((int)Class::Verified, (int)o.cls, o.text);
        TEST_ASSERT_EQUAL_UINT32(TEST_KEY_ID, o.keyId);
        TEST_ASSERT_EQUAL_UINT32(2u << 16 | 1u << 8 | 3u, o.fwVersion); // the block's version
        TEST_ASSERT_EQUAL_MEMORY(want, o.digest, 32);
        TEST_ASSERT_EQUAL_UINT64(f.size(), o.length);
    }
    // Two pieces cut at every position (the block split anywhere)
    for (size_t cut = 1; cut < f.size(); cut++)
    {
        Sha256 h;
        Stream<Sha256> s(MARK, MARK_LEN);
        s.feed(f.data(), cut, h);
        s.feed(f.data() + cut, f.size() - cut, h);
        Outcome o = s.finish(h, f.size(), SigBlock::TARGET_GATEWAY_PRO, keys, 1);
        TEST_ASSERT_EQUAL((int)Class::Verified, (int)o.cls);
        TEST_ASSERT_EQUAL_MEMORY(want, o.digest, 32);
    }
}

static void test_unsigned_and_tails(void)
{
    const std::vector<uint8_t> p = payload();
    uint8_t want[32];
    sha(p, p.size(), want);
    for (size_t chunk : {(size_t)0, (size_t)1, (size_t)7, (size_t)127, (size_t)128, (size_t)129, (size_t)500})
    {
        Outcome o = run(p, chunk);
        TEST_ASSERT_EQUAL((int)Class::Unsigned, (int)o.cls);
        TEST_ASSERT_EQUAL_MEMORY(want, o.digest, 32); // every byte
    }
    // 127 / 128 / 129 bytes of a file (shorter than or exactly the ring)
    for (size_t len : {(size_t)127, (size_t)128, (size_t)129})
    {
        std::vector<uint8_t> small(p.begin(), p.begin() + len);
        TEST_ASSERT_EQUAL((int)Class::Refused, (int)run(small, 1).cls); // no version marker
        memcpy(&small[40], MARK, MARK_LEN);
        uint8_t w[32];
        sha(small, len, w);
        Outcome o = run(small, 1);
        TEST_ASSERT_EQUAL((int)Class::Unsigned, (int)o.cls);
        TEST_ASSERT_EQUAL_MEMORY(w, o.digest, 32);
    }
    // A signed file cut by 1 byte (127 bytes of the block): the magic is not
    // where a block starts -> unsigned when the length is not known ...
    std::vector<uint8_t> cut = signedFile();
    cut.pop_back();
    TEST_ASSERT_EQUAL((int)Class::Unsigned, (int)run(cut, 0).cls);
    // ... refused, never unsigned, against the announced length
    Outcome o = run(cut, 0, sizeof(GW_SIGNED));
    TEST_ASSERT_EQUAL((int)Class::Refused, (int)o.cls);
    TEST_ASSERT_NOT_NULL(strstr(o.text, "incomplete"));
    // Too long against the announced length
    std::vector<uint8_t> longer = signedFile();
    longer.push_back(0);
    TEST_ASSERT_EQUAL((int)Class::Refused, (int)run(longer, 3, sizeof(GW_SIGNED)).cls);
    // One byte after the block (129 bytes after the payload): the last 128
    // bytes start inside the block -> no magic there, unsigned
    TEST_ASSERT_EQUAL((int)Class::Unsigned, (int)run(longer, 3).cls);
    // A block, then one more byte before it: the block's length disagrees
    std::vector<uint8_t> shifted = payload();
    shifted.push_back(0x55);
    shifted.insert(shifted.end(), GW_SIGNED + sizeof(GW_SIGNED) - SigBlock::SIZE, GW_SIGNED + sizeof(GW_SIGNED));
    o = run(shifted, 64);
    TEST_ASSERT_EQUAL((int)Class::Refused, (int)o.cls);
    TEST_ASSERT_TRUE(o.severe);
    TEST_ASSERT_EQUAL((int)SigVerify::Result::WrongLength, (int)o.result);
    // Shorter than an image header
    std::vector<uint8_t> tiny(p.begin(), p.begin() + 10);
    TEST_ASSERT_EQUAL((int)Class::Refused, (int)run(tiny, 0).cls);
}

static void test_classification_matrix(void)
{
    const size_t B = sizeof(GW_SIGNED) - SigBlock::SIZE; // block offset
    // No key in the table (the production state): unsigned with the key id
    Outcome o = run(signedFile(), 0, 0, SigBlock::TARGET_GATEWAY_PRO, keys, 0);
    TEST_ASSERT_EQUAL((int)Class::NoKey, (int)o.cls);
    TEST_ASSERT_EQUAL_UINT32(TEST_KEY_ID, o.keyId);
    TEST_ASSERT_EQUAL((int)Activation::Confirm, (int)activation(o.cls, false, o.fwVersion, 0x020000));
    // Another board id (expLORA's Pro = 1): binding before the key, also without a key
    o = run(signedFile(), 0, 0, 1);
    TEST_ASSERT_EQUAL((int)Class::Refused, (int)o.cls);
    TEST_ASSERT_TRUE(o.severe);
    TEST_ASSERT_EQUAL((int)SigVerify::Result::WrongTarget, (int)o.result);
    TEST_ASSERT_EQUAL((int)SigVerify::Result::WrongTarget,
                      (int)run(signedFile(), 0, 0, 1, keys, 0).result);
    // Changed payload byte
    std::vector<uint8_t> f = signedFile();
    f[300] ^= 1;
    o = run(f, 0);
    TEST_ASSERT_EQUAL((int)SigVerify::Result::WrongHash, (int)o.result);
    TEST_ASSERT_TRUE(o.severe);
    TEST_ASSERT_EQUAL((int)SigVerify::Result::WrongHash, (int)run(f, 0, 0, SigBlock::TARGET_GATEWAY_PRO, keys, 0).result);
    // Kind field changed to an expLORA kind (gateway 1, sensor 2): another product
    for (uint8_t kind : {1, 2})
    {
        f = signedFile();
        f[B + 6] = kind;
        TEST_ASSERT_EQUAL((int)SigVerify::Result::WrongKind, (int)run(f, 0).result);
    }
    // Unknown kind: a malformed block
    f = signedFile();
    f[B + 6] = 4;
    TEST_ASSERT_EQUAL((int)SigVerify::Result::BadBlock, (int)run(f, 0).result);
    // Target field changed (expLORA's Pro / Lite ids)
    for (uint8_t target : {1, 2})
    {
        f = signedFile();
        f[B + 8] = target;
        TEST_ASSERT_EQUAL((int)SigVerify::Result::WrongTarget, (int)run(f, 0).result);
    }
    // A correctly signed expLORA gateway block (kind 1, target 1) for this
    // payload: refused as another product, even when its key is known
    f = payload();
    f.insert(f.end(), FOREIGN_KIND_BLOCK, FOREIGN_KIND_BLOCK + 128);
    o = run(f, 0);
    TEST_ASSERT_EQUAL((int)Class::Refused, (int)o.cls);
    TEST_ASSERT_TRUE(o.severe);
    TEST_ASSERT_EQUAL((int)SigVerify::Result::WrongKind, (int)o.result);
    // This kind for another board (target 1), correctly signed: refused
    f = payload();
    f.insert(f.end(), FOREIGN_TARGET_BLOCK, FOREIGN_TARGET_BLOCK + 128);
    o = run(f, 0);
    TEST_ASSERT_EQUAL((int)Class::Refused, (int)o.cls);
    TEST_ASSERT_EQUAL((int)SigVerify::Result::WrongTarget, (int)o.result);
    // Version field changed: binding ok (trusted field), the signature fails
    f = signedFile();
    f[B + 12] ^= 1;
    o = run(f, 0);
    TEST_ASSERT_EQUAL((int)SigVerify::Result::BadSig, (int)o.result);
    TEST_ASSERT_TRUE(o.severe);
    // ... with no key in the table: unsigned (cannot be checked)
    TEST_ASSERT_EQUAL((int)Class::NoKey, (int)run(f, 0, 0, SigBlock::TARGET_GATEWAY_PRO, keys, 0).cls);
    // Length field changed: the tail says it is no block of this file
    f = signedFile();
    f[B + 16] ^= 1;
    o = run(f, 0);
    TEST_ASSERT_EQUAL((int)SigVerify::Result::WrongLength, (int)o.result);
    // Reserved byte set / key id 0: malformed
    f = signedFile();
    f[B + 125] = 1;
    TEST_ASSERT_EQUAL((int)SigVerify::Result::BadBlock, (int)run(f, 0).result);
    f = signedFile();
    memset(&f[B + 20], 0, 4);
    TEST_ASSERT_EQUAL((int)SigVerify::Result::BadBlock, (int)run(f, 0).result);
    // Signed by another key claiming the test key's id
    f = payload();
    f.insert(f.end(), GW_WRONG_KEY_BLOCK, GW_WRONG_KEY_BLOCK + 128);
    o = run(f, 0);
    TEST_ASSERT_EQUAL((int)SigVerify::Result::BadSig, (int)o.result);
    TEST_ASSERT_EQUAL((int)Activation::Refuse, (int)activation(o.cls, false, o.fwVersion, 0x020000));
}

// An unsigned image (or one signed with an unknown key) must carry this
// firmware's version marker; without it, it is another product
static void test_marker_required(void)
{
    TEST_ASSERT_EQUAL('S', GW_SIGNED[GW_MARKER_OFFSET]);
    std::vector<uint8_t> p = payload();
    TEST_ASSERT_EQUAL((int)Class::Unsigned, (int)run(p, 0).cls);
    // Found across every piece boundary
    for (size_t chunk = 1; chunk < 40; chunk++)
    {
        TEST_ASSERT_EQUAL((int)Class::Unsigned, (int)run(p, chunk).cls);
    }
    // Marker damaged (last byte of the prefix): refused, not severe
    std::vector<uint8_t> q = p;
    q[GW_MARKER_OFFSET + MARK_LEN - 1] = '#';
    Outcome o = run(q, 0);
    TEST_ASSERT_EQUAL((int)Class::Refused, (int)o.cls);
    TEST_ASSERT_FALSE(o.severe);
    TEST_ASSERT_NOT_NULL(strstr(o.text, "marker"));
    // A partial prefix right before the real one is still found (KMP fallback)
    q = p;
    const char *trap = "SMSGW_FSMSGW_FW_VERSION=";
    memcpy(&q[300], trap, strlen(trap));
    q[GW_MARKER_OFFSET] = 'X';
    TEST_ASSERT_EQUAL((int)Class::Unsigned, (int)run(q, 3).cls);
    // Signed with a key that is not in the table, no marker: refused too
    std::vector<uint8_t> f = signedFile();
    f[GW_MARKER_OFFSET] = 'X';
    TEST_ASSERT_EQUAL((int)Class::Refused, (int)run(f, 0, 0, SigBlock::TARGET_GATEWAY_PRO, keys, 0).cls);
    // ... with the marker it is unsigned (unknown key)
    TEST_ASSERT_EQUAL((int)Class::NoKey, (int)run(signedFile(), 0, 0, SigBlock::TARGET_GATEWAY_PRO, keys, 0).cls);
}

static void test_marker_matcher(void)
{
    Marker m("abab", 4);
    const char *t = "aabaabab";
    m.feed(reinterpret_cast<const uint8_t *>(t), 3);
    TEST_ASSERT_FALSE(m.found());
    m.feed(reinterpret_cast<const uint8_t *>(t) + 3, 5);
    TEST_ASSERT_TRUE(m.found());
    Marker none("xyz", 3);
    none.feed(reinterpret_cast<const uint8_t *>(t), 8);
    TEST_ASSERT_FALSE(none.found());
    Marker tooLong("0123456789012345678901234567890123", 34); // > MAX: never found
    tooLong.feed(reinterpret_cast<const uint8_t *>("0123456789012345678901234567890123"), 34);
    TEST_ASSERT_FALSE(tooLong.found());
}

static void test_finish_idempotent(void)
{
    const std::vector<uint8_t> f = signedFile();
    Sha256 h;
    Stream<Sha256> s(MARK, MARK_LEN);
    s.feed(f.data(), f.size(), h);
    Outcome a = s.finish(h, 0, SigBlock::TARGET_GATEWAY_PRO, keys, 1);
    Outcome b = s.finish(h, 0, SigBlock::TARGET_GATEWAY_PRO, keys, 1);
    TEST_ASSERT_EQUAL((int)Class::Verified, (int)b.cls);
    TEST_ASSERT_EQUAL_MEMORY(a.digest, b.digest, 32);
    // TailRing itself: a second finish passes nothing more to the sink and
    // returns the same tail; writes after it are ignored
    struct Count
    {
        size_t n = 0;
        void update(const uint8_t *, size_t len) { n += len; }
    } sink;
    SigBlock::TailRing ring;
    const std::vector<uint8_t> p = payload();
    ring.write(p.data(), p.size(), sink);
    SigBlock::Block blk;
    SigBlock::Format fmt;
    TEST_ASSERT_EQUAL((int)SigBlock::Tail::Unsigned, (int)ring.finish(sink, blk, fmt));
    TEST_ASSERT_EQUAL(p.size(), sink.n);
    TEST_ASSERT_EQUAL((int)SigBlock::Tail::Unsigned, (int)ring.finish(sink, blk, fmt));
    ring.write(p.data(), 10, sink);
    TEST_ASSERT_EQUAL(p.size(), sink.n);
    TEST_ASSERT_EQUAL_UINT64(p.size(), ring.total());
    SigBlock::TailRing ring2;
    Count sink2;
    ring2.write(f.data(), f.size(), sink2);
    TEST_ASSERT_EQUAL((int)SigBlock::Tail::Signed, (int)ring2.finish(sink2, blk, fmt));
    SigBlock::Block blk2;
    TEST_ASSERT_EQUAL((int)SigBlock::Tail::Signed, (int)ring2.finish(sink2, blk2, fmt));
    TEST_ASSERT_EQUAL((int)SigBlock::Format::Ok, (int)fmt);
    TEST_ASSERT_EQUAL_UINT32(blk.keyId, blk2.keyId);
    TEST_ASSERT_EQUAL(f.size() - SigBlock::SIZE, sink2.n);
}

static void test_head_check(void)
{
    std::vector<uint8_t> f = signedFile();
    TEST_ASSERT_EQUAL((int)HeadError::None, (int)checkHead(f.data(), f.size(), 0));
    TEST_ASSERT_EQUAL((int)HeadError::OtherChip, (int)checkHead(f.data(), f.size(), 9)); // ESP32-S3
    TEST_ASSERT_EQUAL((int)HeadError::Short, (int)checkHead(f.data(), 23, 0));
    f[0] = 0;
    TEST_ASSERT_EQUAL((int)HeadError::NotImage, (int)checkHead(f.data(), f.size(), 0));
}

static void test_activation_rule(void)
{
    const uint32_t run = 0x020000; // 2.0.0
    TEST_ASSERT_EQUAL((int)Activation::Activate, (int)activation(Class::Verified, false, 0x020001, run));
    TEST_ASSERT_EQUAL((int)Activation::Activate, (int)activation(Class::Verified, true, 0x020100, run));
    TEST_ASSERT_EQUAL((int)Activation::Confirm, (int)activation(Class::Unsigned, false, 0, run));
    TEST_ASSERT_EQUAL((int)Activation::Confirm, (int)activation(Class::NoKey, false, 0x020001, run));
    TEST_ASSERT_EQUAL((int)Activation::Refuse, (int)activation(Class::Unsigned, true, 0, run));
    TEST_ASSERT_EQUAL((int)Activation::Refuse, (int)activation(Class::NoKey, true, 0x020001, run));
    TEST_ASSERT_EQUAL((int)Activation::Refuse, (int)activation(Class::Refused, false, 0x020001, run));
    Outcome none;
    TEST_ASSERT_EQUAL((int)Activation::Refuse, (int)activation(none.cls, false, 0, run)); // value-initialised
}

// A verified older version waits for the confirmation (also with "Signed
// images only" on - it is signed); the same version is a reinstall
static void test_downgrade_rule(void)
{
    uint32_t run = 0;
    TEST_ASSERT_TRUE(parseVersion("2.0.0", run));
    TEST_ASSERT_EQUAL_HEX32(0x020000, run);
    TEST_ASSERT_EQUAL((int)Activation::Activate, (int)activation(Class::Verified, false, 0x020000, run)); // same
    TEST_ASSERT_EQUAL((int)Activation::Activate, (int)activation(Class::Verified, true, 0x020000, run));
    TEST_ASSERT_EQUAL((int)Activation::Confirm, (int)activation(Class::Verified, false, 0x01FFFF, run)); // 1.255.255
    TEST_ASSERT_EQUAL((int)Activation::Confirm, (int)activation(Class::Verified, true, 0x010200, run));  // 1.2.0
    TEST_ASSERT_TRUE(isDowngrade(Class::Verified, 0x010200, run));
    TEST_ASSERT_FALSE(isDowngrade(Class::Verified, 0x020000, run));
    TEST_ASSERT_FALSE(isDowngrade(Class::NoKey, 0x010200, run)); // unsigned: the confirmation anyway
    // Running version text not maj.min.pat (e.g. "2.1.0-rc1"): fails closed -
    // every verified image needs the confirmation, also with "Signed images only"
    const uint32_t unknown = runningVersionOf("2.1.0-rc1");
    TEST_ASSERT_EQUAL_HEX32(VERSION_UNKNOWN, unknown);
    TEST_ASSERT_EQUAL_HEX32(VERSION_UNKNOWN, runningVersionOf(nullptr));
    TEST_ASSERT_EQUAL_HEX32(0x020100, runningVersionOf("2.1.0"));
    TEST_ASSERT_TRUE(isDowngrade(Class::Verified, 0x010200, unknown));
    TEST_ASSERT_TRUE(isDowngrade(Class::Verified, 0x020100, unknown));
    TEST_ASSERT_TRUE(isDowngrade(Class::Verified, 0xFFFFFF, unknown));
    TEST_ASSERT_FALSE(isDowngrade(Class::NoKey, 0x020100, unknown));
    TEST_ASSERT_EQUAL((int)Activation::Confirm, (int)activation(Class::Verified, false, 0x020100, unknown));
    TEST_ASSERT_EQUAL((int)Activation::Confirm, (int)activation(Class::Verified, true, 0x030000, unknown));
    TEST_ASSERT_EQUAL((int)Activation::Refuse, (int)activation(Class::NoKey, true, 0x020100, unknown));
    TEST_ASSERT_FALSE(isDowngrade(Class::Verified, 0x000000, 0)); // 0.0.0 is a real version
    // Version text
    uint32_t v = 7;
    TEST_ASSERT_TRUE(parseVersion("1.2.13", v));
    TEST_ASSERT_EQUAL_HEX32(0x01020D, v);
    TEST_ASSERT_TRUE(parseVersion("255.255.255", v));
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFF, v);
    const char *bad[] = {"", "2", "2.0", "2.0.", "2.0.0.1", "2.0.256", "a.b.c", "2..0", "2.0.0 ", " 2.0.0", "-1.0.0"};
    for (const char *b : bad)
    {
        TEST_ASSERT_FALSE_MESSAGE(parseVersion(b, v), b);
        TEST_ASSERT_EQUAL_UINT32(0, v);
    }
    TEST_ASSERT_FALSE(parseVersion(nullptr, v));
    // Its confirmation: same binding; "Signed images only" does not refuse it
    Pending p;
    uint8_t d[32] = {1, 2, 3};
    p.valid = true;
    memcpy(p.digest, d, 32);
    p.session = 42;
    p.createdMs = 1000;
    p.signedImage = true;
    TEST_ASSERT_EQUAL((int)Confirm::Ok, (int)checkConfirm(p, d, 42, 2000, true));
    TEST_ASSERT_EQUAL((int)Confirm::Ok, (int)checkConfirm(p, d, 42, 2000, false));
    TEST_ASSERT_EQUAL((int)Confirm::OtherSession, (int)checkConfirm(p, d, 41, 2000, true));
    TEST_ASSERT_EQUAL((int)Confirm::Expired, (int)checkConfirm(p, d, 42, 1000 + CONFIRM_VALID_MS, true));
    p.signedImage = false;
    TEST_ASSERT_EQUAL((int)Confirm::SignedOnly, (int)checkConfirm(p, d, 42, 2000, true));
}

// An image left waiting across a restart: erased unless it runs or otadata
// starts it
static void test_left_image_erase(void)
{
    // recorded, running, boot target, running PENDING_VERIFY, slot VALID
    TEST_ASSERT_TRUE(leftImageErased(true, false, false, false, false));
    TEST_ASSERT_FALSE(leftImageErased(false, false, false, false, false)); // no record
    TEST_ASSERT_FALSE(leftImageErased(true, true, false, false, false));   // the running slot
    TEST_ASSERT_FALSE(leftImageErased(true, false, true, false, false));   // the boot target
    TEST_ASSERT_FALSE(leftImageErased(true, true, true, false, false));
    // A stale record: the running image is still being validated - the other
    // slot is its rollback target
    TEST_ASSERT_FALSE(leftImageErased(true, false, false, true, false));
    // ... or otadata marks the slot VALID (it ran and was validated; a
    // never-activated image has no otadata entry)
    TEST_ASSERT_FALSE(leftImageErased(true, false, false, false, true));
    TEST_ASSERT_FALSE(leftImageErased(true, false, false, true, true));
    for (int m = 0; m < 32; m++)
    {
        const bool expect = m == 1; // only recorded alone
        TEST_ASSERT_EQUAL(expect, leftImageErased(m & 1, m & 2, m & 4, m & 8, m & 16));
    }
}

// The committed FIRMWARE_VERSION is maj.min.pat (the downgrade check and the
// release tools parse it; a pre-release text makes every verified install
// need a confirmation)
static void test_firmware_version_parses(void)
{
    uint32_t v = 0;
    TEST_ASSERT_TRUE_MESSAGE(parseVersion(FIRMWARE_VERSION, v), FIRMWARE_VERSION);
    TEST_ASSERT_NOT_EQUAL(VERSION_UNKNOWN, runningVersionOf(FIRMWARE_VERSION));
}

static void test_confirm_binding(void)
{
    Pending p;
    uint8_t d[32], other[32];
    for (int i = 0; i < 32; i++)
    {
        d[i] = (uint8_t)i;
        other[i] = (uint8_t)(i + 1);
    }
    TEST_ASSERT_EQUAL((int)Confirm::None, (int)checkConfirm(p, d, 7, 1000, false));
    p.valid = true;
    memcpy(p.digest, d, 32);
    p.length = 1830000;
    p.session = 0xABCDEF;
    p.createdMs = 0xFFFFF000u; // wraps during the 10 minutes
    TEST_ASSERT_EQUAL((int)Confirm::Ok, (int)checkConfirm(p, d, 0xABCDEF, 0xFFFFF000u + 1000, false));
    TEST_ASSERT_EQUAL((int)Confirm::Ok, (int)checkConfirm(p, d, 0xABCDEF, 0xFFFFF000u + 599999, false));
    TEST_ASSERT_EQUAL((int)Confirm::Expired, (int)checkConfirm(p, d, 0xABCDEF, 0xFFFFF000u + 600000, false));
    TEST_ASSERT_EQUAL((int)Confirm::OtherImage, (int)checkConfirm(p, other, 0xABCDEF, 0xFFFFF000u + 10, false));
    TEST_ASSERT_EQUAL((int)Confirm::OtherSession, (int)checkConfirm(p, d, 0xABCDEE, 0xFFFFF000u + 10, false));
    TEST_ASSERT_EQUAL((int)Confirm::OtherSession, (int)checkConfirm(p, d, 0, 0xFFFFF000u + 10, false));
    TEST_ASSERT_EQUAL((int)Confirm::SignedOnly, (int)checkConfirm(p, d, 0xABCDEF, 0xFFFFF000u + 10, true));
    TEST_ASSERT_EQUAL_UINT32(600000 - 10, confirmLeftMs(p, 0xFFFFF000u + 10));
    // Written without a session: never confirmable
    Pending q = p;
    q.session = 0;
    TEST_ASSERT_EQUAL((int)Confirm::OtherSession, (int)checkConfirm(q, d, 0, 0xFFFFF000u + 10, false));
    // Digest text
    char hex[65];
    digestHex(d, hex);
    TEST_ASSERT_EQUAL_STRING("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", hex);
    uint8_t back[32];
    TEST_ASSERT_TRUE(parseDigest(hex, back));
    TEST_ASSERT_EQUAL_MEMORY(d, back, 32);
    TEST_ASSERT_TRUE(parseDigest("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", back));
    TEST_ASSERT_EQUAL_MEMORY(d, back, 32);
    TEST_ASSERT_FALSE(parseDigest("00", back));
    TEST_ASSERT_FALSE(parseDigest("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1g", back));
    TEST_ASSERT_FALSE(parseDigest(nullptr, back));
    TEST_ASSERT_FALSE(parseDigest("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0", back));
}

static void test_validation_policy(void)
{
    Validation v;
    TEST_ASSERT_EQUAL_UINT32(120, v.leftS(0));
    TEST_ASSERT_FALSE(v.step(1000, false, true)); // web server not up yet
    TEST_ASSERT_FALSE(v.step(2000, true, true));  // counting from here
    TEST_ASSERT_EQUAL_UINT32(120, v.leftS(2000));
    TEST_ASSERT_FALSE(v.step(60000, true, true));
    TEST_ASSERT_EQUAL_UINT32(62, v.leftS(60000));
    TEST_ASSERT_FALSE(v.step(61000, true, false)); // liveness unhealthy: starts again
    TEST_ASSERT_FALSE(v.step(62000, true, true));
    TEST_ASSERT_FALSE(v.step(62000 + 119999, true, true));
    TEST_ASSERT_TRUE(v.step(62000 + 120000, true, true));
    TEST_ASSERT_TRUE(v.done());
    TEST_ASSERT_FALSE(v.step(62000 + 130000, true, true)); // once
    TEST_ASSERT_EQUAL_UINT32(0, v.leftS(62000 + 130000));
    // millis() wrap
    Validation w;
    w.step(0xFFFFFF00u, true, true);
    TEST_ASSERT_FALSE(w.step(0xFFFFFF00u + 1000, true, true));
    TEST_ASSERT_TRUE(w.step(0xFFFFFF00u + 120000, true, true));
    // Marked (valid, or the marking failed): done
    Validation r;
    r.step(0, true, true);
    r.markDone();
    TEST_ASSERT_TRUE(r.done());
    TEST_ASSERT_FALSE(r.step(200000, true, true));
}

// A requested restart while a new firmware waits for its validation: it
// waits for the validation (never validates it), at most 180 s from the
// request; an image whose marking failed, or that has not passed by then,
// restarts unvalidated (the bootloader rolls back)
static void test_restart_gate(void)
{
    TEST_ASSERT_EQUAL(RESTART_WAIT_MAX_MS, VALIDATE_AFTER_MS + 60000);
    // Nothing pending: at once
    TEST_ASSERT_TRUE(restartGate(false, false, 0) == RestartGate::Now);
    TEST_ASSERT_TRUE(restartGate(false, true, 0) == RestartGate::Now);
    TEST_ASSERT_TRUE(restartGate(false, false, 500000) == RestartGate::Now);
    // Pending: waits, up to the cap
    TEST_ASSERT_TRUE(restartGate(true, false, 0) == RestartGate::Wait);
    TEST_ASSERT_TRUE(restartGate(true, false, RESTART_WAIT_MAX_MS - 1) == RestartGate::Wait);
    TEST_ASSERT_TRUE(restartGate(true, false, RESTART_WAIT_MAX_MS) == RestartGate::Rollback);
    // Marking failed for good: no wait (the next restart rolls back anyway)
    TEST_ASSERT_TRUE(restartGate(true, true, 0) == RestartGate::Rollback);
    // Together with the validation: a restart asked 10 s after the boot of
    // a healthy image happens right after its validation (the gate is
    // asked every loop pass; pending ends with the marking)
    Validation v;
    v.step(0, true, true);
    uint32_t restartAt = 0;
    bool pending = true;
    for (uint32_t t = 10000; t <= 400000 && !restartAt; t += 100)
    {
        if (pending && v.step(t, true, true))
        {
            pending = false; // marked valid
        }
        if (restartGate(pending, false, t - 10000) != RestartGate::Wait)
        {
            restartAt = t;
        }
    }
    TEST_ASSERT_EQUAL_UINT32(120000, restartAt);
    TEST_ASSERT_FALSE(pending);
    // An unhealthy image (a health dip every 100 s): never validated, the
    // restart goes ahead unvalidated at the cap
    Validation u;
    pending = true;
    RestartGate g = RestartGate::Wait;
    uint32_t t = 10000;
    for (; t <= 400000 && g == RestartGate::Wait; t += 100)
    {
        if (u.step(t, true, t % 100000 != 0))
        {
            pending = false;
        }
        g = restartGate(pending, false, t - 10000);
    }
    TEST_ASSERT_TRUE(pending);
    TEST_ASSERT_TRUE(g == RestartGate::Rollback);
    TEST_ASSERT_EQUAL_UINT32(10000 + RESTART_WAIT_MAX_MS, t - 100);
}

// The restart request: the first one counts (a second click or another
// save during the wait moves neither the time nor the cap), the time is
// read once (a waited time never wraps into the cap)
static void test_restart_request(void)
{
    RestartRequest r;
    uint32_t waited = 7;
    TEST_ASSERT_FALSE(r.requested());
    TEST_ASSERT_FALSE(r.due(1000, waited));
    TEST_ASSERT_TRUE(r.request(1000, 1500, "web interface"));
    TEST_ASSERT_TRUE(r.requested());
    TEST_ASSERT_FALSE(r.due(2499, waited));
    TEST_ASSERT_TRUE(r.due(2500, waited));
    TEST_ASSERT_EQUAL_UINT32(0, waited);
    // Requests 20 s and 100 s later change nothing
    TEST_ASSERT_FALSE(r.request(21000, 1500, "serial console"));
    TEST_ASSERT_FALSE(r.request(101000, 1500, "web interface"));
    TEST_ASSERT_EQUAL_STRING("web interface", r.why());
    TEST_ASSERT_TRUE(r.due(102000, waited));
    TEST_ASSERT_EQUAL_UINT32(99500, waited);
    // The cap from the first request: an image that never validates is
    // restarted (rolled back) 180 s after it, whatever came later
    uint32_t t = 2500;
    for (; t < 1000000; t += 1000)
    {
        if (t % 20000 == 0)
        {
            r.request(t, 1500, "web interface");
        }
        TEST_ASSERT_TRUE(r.due(t, waited));
        if (restartGate(true, false, waited) == RestartGate::Rollback)
        {
            break;
        }
    }
    TEST_ASSERT_EQUAL_UINT32(2500 + RESTART_WAIT_MAX_MS, t);
    // Across the millis() wrap
    RestartRequest w;
    w.request(0xFFFFF000u, 1500, "web interface");
    TEST_ASSERT_FALSE(w.due(0xFFFFF000u + 1000, waited));
    TEST_ASSERT_TRUE(w.due(0xFFFFF000u + 1500 + 10000, waited)); // after the wrap
    TEST_ASSERT_EQUAL_UINT32(10000, waited);
    TEST_ASSERT_TRUE(restartGate(true, false, waited) == RestartGate::Wait);
}

static void test_boot_outcome(void)
{
    TEST_ASSERT_EQUAL((int)Boot::Nothing, (int)bootOutcome(false, false, false));
    TEST_ASSERT_EQUAL((int)Boot::Nothing, (int)bootOutcome(false, true, true));
    TEST_ASSERT_EQUAL((int)Boot::Running, (int)bootOutcome(true, true, false));
    TEST_ASSERT_EQUAL((int)Boot::RolledBack, (int)bootOutcome(true, false, true));
    TEST_ASSERT_EQUAL((int)Boot::NotRunning, (int)bootOutcome(true, false, false));
}

int main(int, char **)
{
    initKeys();
    UNITY_BEGIN();
    RUN_TEST(test_verified_every_chunking);
    RUN_TEST(test_unsigned_and_tails);
    RUN_TEST(test_classification_matrix);
    RUN_TEST(test_marker_required);
    RUN_TEST(test_marker_matcher);
    RUN_TEST(test_finish_idempotent);
    RUN_TEST(test_head_check);
    RUN_TEST(test_activation_rule);
    RUN_TEST(test_downgrade_rule);
    RUN_TEST(test_left_image_erase);
    RUN_TEST(test_firmware_version_parses);
    RUN_TEST(test_confirm_binding);
    RUN_TEST(test_validation_policy);
    RUN_TEST(test_restart_gate);
    RUN_TEST(test_restart_request);
    RUN_TEST(test_boot_outcome);
    return UNITY_END();
}
