/**
 * Native unit tests for HtmlEscape (src/Web/HtmlEscape.h): HTML and JSON
 * escaping of untrusted text, the allow-list of return pages.
 *
 * Run:   pio test -e native
 */

#include <unity.h>
#include <string>

#include "../../src/Web/HtmlEscape.h"

void setUp(void) {}
void tearDown(void) {}

static std::string html(const char *s)
{
    std::string out;
    HtmlEscape::appendHtml(out, s);
    return out;
}

static std::string json(const char *s)
{
    std::string out;
    HtmlEscape::appendJson(out, s);
    return out;
}

static void test_html(void)
{
    TEST_ASSERT_EQUAL_STRING("plain text 123", html("plain text 123").c_str());
    TEST_ASSERT_EQUAL_STRING("&lt;script&gt;alert(1)&lt;/script&gt;", html("<script>alert(1)</script>").c_str());
    TEST_ASSERT_EQUAL_STRING("&#39; onmouseover=&quot;x&quot; &amp;amp;",
                             html("' onmouseover=\"x\" &amp;").c_str());
    TEST_ASSERT_EQUAL_STRING("a b\tc\nd", html("a\x01" "b\tc\nd").c_str());
    TEST_ASSERT_EQUAL_STRING("\xc5\xa1\xc4\x8d", html("\xc5\xa1\xc4\x8d").c_str()); // UTF-8 kept
    TEST_ASSERT_EQUAL_STRING("", html(nullptr).c_str());
    TEST_ASSERT_EQUAL_STRING("", html("").c_str());
}

static void test_json(void)
{
    TEST_ASSERT_EQUAL_STRING("a\\\"b\\\\c", json("a\"b\\c").c_str());
    TEST_ASSERT_EQUAL_STRING("x\\u000ay\\u001f", json("x\ny\x1f").c_str());
    TEST_ASSERT_EQUAL_STRING("<ok>", json("<ok>").c_str());
    TEST_ASSERT_EQUAL_STRING("", json(nullptr).c_str());
}

static void test_safe_page(void)
{
    static const char *const pages[] = {"/", "/network", "/logs"};
    TEST_ASSERT_EQUAL_STRING("/network", HtmlEscape::safePage("/network", pages, 3));
    TEST_ASSERT_EQUAL_STRING("/logs", HtmlEscape::safePage("/logs", pages, 3));
    for (const char *bad : {"//evil.example", "http://evil.example/", "/network2", "/net", "/logs/clear",
                            "/system/restart", "", "javascript:alert(1)"})
    {
        TEST_ASSERT_EQUAL_STRING_MESSAGE("/", HtmlEscape::safePage(bad, pages, 3), bad);
    }
    TEST_ASSERT_EQUAL_STRING("/", HtmlEscape::safePage(nullptr, pages, 3));
}

int main(int, char **)
{
    UNITY_BEGIN();
    RUN_TEST(test_html);
    RUN_TEST(test_json);
    RUN_TEST(test_safe_page);
    return UNITY_END();
}
