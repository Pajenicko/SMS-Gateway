/**
 * Native tests of the message-status table (src/Store/MsgStatus.h,
 * design 3.5): every combination of up to 3 parts x 8 part states x 6
 * report bytes x report asked x deadline is checked against a second,
 * independent reading of the table (each row a predicate, first match
 * wins), plus the rows one by one.
 *
 * Run:   pio test -e native
 */

#include <unity.h>

#include <vector>

#include "../../src/Store/MsgStatus.h"

using namespace Store;

void setUp(void) {}
void tearDown(void) {}

// The table read row by row (design 3.5)
static StatusResult reference(const std::vector<Part> &p, const std::vector<uint8_t> &r, bool asked, bool deadline)
{
    auto count = [&](Part x) {
        size_t n = 0;
        for (Part q : p)
        {
            n += q == x;
        }
        return n;
    };
    const size_t n = p.size();
    const size_t sent = count(Part::Sent), queued = count(Part::Queued), sending = count(Part::Sending),
                 unknown = count(Part::Unknown), canceled = count(Part::Canceled);
    // 1
    if (canceled > 0 && sent == 0 && sending == 0 && unknown == 0)
    {
        return {Status::Canceled, true};
    }
    // 2
    if (sending > 0 || (sent > 0 && queued > 0))
    {
        return {Status::Sending, false};
    }
    // 3
    if (sent == 0 && unknown == 0 && queued > 0)
    {
        return {Status::Queued, false};
    }
    // 4
    if (sent == 0 && unknown > 0)
    {
        return {Status::Unknown, true};
    }
    // 5
    if (sent == 0)
    {
        for (Part q : p)
        {
            if (q == Part::Failed)
            {
                return {Status::Failed, true};
            }
            if (q == Part::Expired)
            {
                return {Status::Expired, true};
            }
        }
        return {Status::Failed, true};
    }
    // 6
    if (sent < n)
    {
        return {Status::PartiallySent, true};
    }
    // 9 (no report asked)
    if (!asked)
    {
        return {Status::Sent, true};
    }
    // 7
    for (uint8_t b : r)
    {
        if (b >= 0x40 && b <= 0x7F)
        {
            return {Status::Undelivered, true};
        }
    }
    // 8
    bool all = true;
    for (uint8_t b : r)
    {
        all = all && b <= 0x1F;
    }
    if (all)
    {
        return {Status::Delivered, true};
    }
    // 10
    bool open = false;
    for (uint8_t b : r)
    {
        open = open || b == Report::AWAITING || (b >= 0x20 && b <= 0x3F);
    }
    return {Status::Sent, !open || deadline};
}

static void test_exhaustive(void)
{
    const uint8_t reps[] = {Report::NONE, Report::AWAITING, 0x00, 0x25, 0x45, Report::DROPPED};
    size_t cases = 0;
    for (size_t n = 1; n <= 3; n++)
    {
        size_t combos = 1;
        for (size_t i = 0; i < n; i++)
        {
            combos *= 8 * 6;
        }
        for (size_t c = 0; c < combos; c++)
        {
            std::vector<Part> p(n);
            std::vector<uint8_t> r(n);
            size_t x = c;
            for (size_t i = 0; i < n; i++)
            {
                p[i] = (Part)(x % 8);
                x /= 8;
                r[i] = reps[x % 6];
                x /= 6;
            }
            for (int asked = 0; asked < 2; asked++)
            {
                for (int dl = 0; dl < 2; dl++)
                {
                    const StatusResult a = messageStatus(p.data(), n, r.data(), asked, dl);
                    const StatusResult b = reference(p, r, asked, dl);
                    TEST_ASSERT_EQUAL_STRING(statusName(b.status), statusName(a.status));
                    TEST_ASSERT_EQUAL(b.final, a.final);
                    cases++;
                }
            }
        }
    }
    TEST_ASSERT_EQUAL_UINT32(4 * (48 + 48 * 48 + 48 * 48 * 48), cases);
}

static StatusResult st(std::initializer_list<Part> p, std::initializer_list<uint8_t> r = {}, bool asked = false,
                       bool deadline = false)
{
    std::vector<Part> pv(p);
    std::vector<uint8_t> rv(r);
    rv.resize(pv.size(), Report::AWAITING);
    return messageStatus(pv.data(), pv.size(), rv.data(), asked, deadline);
}

static void test_rows(void)
{
    // 1 canceled before anything was sent
    TEST_ASSERT_EQUAL(Status::Canceled, st({Part::Canceled, Part::Canceled}).status);
    // ... but some sent first: partially sent
    TEST_ASSERT_EQUAL(Status::PartiallySent, st({Part::Sent, Part::Canceled}).status);
    // 2 sending
    TEST_ASSERT_EQUAL(Status::Sending, st({Part::Sending, Part::Queued}).status);
    TEST_ASSERT_EQUAL(Status::Sending, st({Part::Sent, Part::Queued}).status);
    TEST_ASSERT_FALSE(st({Part::Sent, Part::Queued}).final);
    // 3 queued
    TEST_ASSERT_EQUAL(Status::Queued, st({Part::Queued, Part::Queued}).status);
    // 4 unknown
    const StatusResult u = st({Part::Unknown, Part::Skipped});
    TEST_ASSERT_EQUAL(Status::Unknown, u.status);
    TEST_ASSERT_TRUE(u.final);
    // 5 failed / expired
    TEST_ASSERT_EQUAL(Status::Failed, st({Part::Failed, Part::Skipped}).status);
    TEST_ASSERT_EQUAL(Status::Expired, st({Part::Expired, Part::Skipped}).status);
    // 6 partially sent
    TEST_ASSERT_EQUAL(Status::PartiallySent, st({Part::Sent, Part::Unknown, Part::Skipped}).status);
    TEST_ASSERT_EQUAL(Status::PartiallySent, st({Part::Sent, Part::Expired}).status);
    // 7 undelivered (one bad report)
    TEST_ASSERT_EQUAL(Status::Undelivered, st({Part::Sent, Part::Sent}, {0x00, 0x41}, true).status);
    // 8 delivered
    const StatusResult d = st({Part::Sent, Part::Sent}, {0x00, 0x1F}, true);
    TEST_ASSERT_EQUAL(Status::Delivered, d.status);
    TEST_ASSERT_TRUE(d.final);
    // 9 sent, no report asked: final
    TEST_ASSERT_TRUE(st({Part::Sent}).final);
    // 10 reports missing / pending: not final until the deadline
    StatusResult s = st({Part::Sent, Part::Sent}, {0x00, Report::AWAITING}, true);
    TEST_ASSERT_EQUAL(Status::Sent, s.status);
    TEST_ASSERT_FALSE(s.final);
    s = st({Part::Sent}, {0x30}, true);
    TEST_ASSERT_FALSE(s.final);
    s = st({Part::Sent}, {0x30}, true, true);
    TEST_ASSERT_TRUE(s.final);
    // A dropped report (full table / evicted): final sent
    s = st({Part::Sent, Part::Sent}, {0x00, Report::DROPPED}, true);
    TEST_ASSERT_EQUAL(Status::Sent, s.status);
    TEST_ASSERT_TRUE(s.final);
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_exhaustive);
    RUN_TEST(test_rows);
    return UNITY_END();
}
