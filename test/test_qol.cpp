// Host-side tests for the pure QoL helpers (src/qol_util.h).
// Run: pio test -e native
#include <unity.h>
#include <string.h>
#include "qol_util.h"

void setUp() {}
void tearDown() {}

// ---------- alias names ----------
void test_alias_name_valid() {
  TEST_ASSERT_TRUE(qolAliasNameValid("Living Room TV"));
  TEST_ASSERT_TRUE(qolAliasNameValid("a"));
  TEST_ASSERT_TRUE(qolAliasNameValid("X"));
  TEST_ASSERT_TRUE(qolAliasNameValid("device-01_2.3"));
}
void test_alias_name_invalid() {
  TEST_ASSERT_FALSE(qolAliasNameValid(""));                    // empty
  TEST_ASSERT_FALSE(qolAliasNameValid(" leadingspace"));       // leading space
  TEST_ASSERT_FALSE(qolAliasNameValid("trailingspace "));      // trailing space
  TEST_ASSERT_FALSE(qolAliasNameValid("tab\there"));           // control char
  TEST_ASSERT_FALSE(qolAliasNameValid("new\nline"));
  TEST_ASSERT_FALSE(qolAliasNameValid("<script>"));            // printable but markup — allowed? see below
}
void test_alias_name_length() {
  char buf[40];
  memset(buf, 'a', 32); buf[32] = 0;
  TEST_ASSERT_TRUE(qolAliasNameValid(buf));                    // exactly 32 ok
  memset(buf, 'a', 33); buf[33] = 0;
  TEST_ASSERT_FALSE(qolAliasNameValid(buf));                   // 33 rejected
}

// ---------- IPv4 ----------
void test_ipv4_valid() {
  uint32_t ip = 0;
  TEST_ASSERT_TRUE(qolParseIpv4("192.168.1.1", &ip));
  TEST_ASSERT_EQUAL_UINT32(0xC0A80101, ip);
  TEST_ASSERT_TRUE(qolParseIpv4("0.0.0.0", &ip));
  TEST_ASSERT_TRUE(qolParseIpv4("255.255.255.255", &ip));
  TEST_ASSERT_TRUE(qolParseIpv4("9.9.9.9", &ip));
}
void test_ipv4_invalid() {
  TEST_ASSERT_FALSE(qolParseIpv4("", nullptr));
  TEST_ASSERT_FALSE(qolParseIpv4("1.2.3", nullptr));
  TEST_ASSERT_FALSE(qolParseIpv4("1.2.3.4.5", nullptr));
  TEST_ASSERT_FALSE(qolParseIpv4("256.1.1.1", nullptr));
  TEST_ASSERT_FALSE(qolParseIpv4("1.2.3.04", nullptr));        // leading zero
  TEST_ASSERT_FALSE(qolParseIpv4("1.2.3.", nullptr));
  TEST_ASSERT_FALSE(qolParseIpv4(".1.2.3", nullptr));
  TEST_ASSERT_FALSE(qolParseIpv4("1.2.3.a", nullptr));
  TEST_ASSERT_FALSE(qolParseIpv4("999.1.1.1", nullptr));
  TEST_ASSERT_FALSE(qolParseIpv4("1..2.3", nullptr));
}
void test_ipv4_to_ipaddr_dword() {
  // Must match (uint32_t)IPAddress("a.b.c.d") on little-endian Xtensa:
  // the byte-reversed form, so IPAddress(dword).toString() round-trips.
  uint32_t be = 0;
  TEST_ASSERT_TRUE(qolParseIpv4("192.168.1.1", &be));
  TEST_ASSERT_EQUAL_UINT32(0x0101A8C0, qolIpv4ToIpAddr(be));
  TEST_ASSERT_TRUE(qolParseIpv4("105.137.168.192", &be));
  TEST_ASSERT_EQUAL_UINT32(0xC0A88969, qolIpv4ToIpAddr(be));
  TEST_ASSERT_EQUAL_UINT32(0, qolIpv4ToIpAddr(0));
  TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFF, qolIpv4ToIpAddr(0xFFFFFFFF));
}

// ---------- MAC ----------
void test_mac_valid() {
  uint8_t m[6];
  TEST_ASSERT_TRUE(qolParseMac("aa:bb:cc:dd:ee:ff", m));
  TEST_ASSERT_EQUAL_UINT8(0xaa, m[0]);
  TEST_ASSERT_EQUAL_UINT8(0xff, m[5]);
  TEST_ASSERT_TRUE(qolParseMac("AA:BB:CC:DD:EE:FF", m));       // case-insensitive
  TEST_ASSERT_TRUE(qolParseMac("01:02:03:04:05:06", m));
}
void test_mac_invalid() {
  uint8_t m[6];
  TEST_ASSERT_FALSE(qolParseMac("00:00:00:00:00:00", m));      // all-zero = unknown
  TEST_ASSERT_FALSE(qolParseMac("gg:bb:cc:dd:ee:ff", m));
  TEST_ASSERT_FALSE(qolParseMac("aa-bb-cc-dd-ee-ff", m));
  TEST_ASSERT_FALSE(qolParseMac("aabbccddeeff", m));
  TEST_ASSERT_FALSE(qolParseMac("aa:bb:cc:dd:ee", m));
  TEST_ASSERT_FALSE(qolParseMac("aa:bb:cc:dd:ee:ff00", m));
  TEST_ASSERT_FALSE(qolParseMac(nullptr, m));
}
void test_mac_zero_helper() {
  uint8_t z[6] = {0}, nz[6] = {0,0,0,0,0,1};
  TEST_ASSERT_TRUE(qolMacIsZero(z));
  TEST_ASSERT_FALSE(qolMacIsZero(nz));
}

// ---------- version compare ----------
void test_version_parse() {
  int v[3];
  TEST_ASSERT_TRUE(qolParseVersion("1.4.0-s3", v));
  TEST_ASSERT_EQUAL_INT(1, v[0]); TEST_ASSERT_EQUAL_INT(4, v[1]); TEST_ASSERT_EQUAL_INT(0, v[2]);
  TEST_ASSERT_TRUE(qolParseVersion("v2.0", v));
  TEST_ASSERT_EQUAL_INT(2, v[0]); TEST_ASSERT_EQUAL_INT(0, v[1]); TEST_ASSERT_EQUAL_INT(0, v[2]);
  TEST_ASSERT_FALSE(qolParseVersion("", v));
  TEST_ASSERT_FALSE(qolParseVersion("abc", v));
}
void test_version_compare() {
  TEST_ASSERT_TRUE(qolVersionCompare("1.4.0-s3", "v1.3.0") > 0);
  TEST_ASSERT_TRUE(qolVersionCompare("1.3.0-s3", "v1.4.0") < 0);
  TEST_ASSERT_EQUAL_INT(0, qolVersionCompare("1.4.0-s3", "v1.4.0"));
  TEST_ASSERT_EQUAL_INT(0, qolVersionCompare("1.4.0", "1.4.0.9"));  // extra component ignored
  TEST_ASSERT_TRUE(qolVersionCompare("1.10.0", "1.9.9") > 0);      // numeric, not string
  TEST_ASSERT_TRUE(qolVersionCompare("2.0.0", "1.99.99") > 0);
}

// ---------- domain validation ----------
void test_domain_valid() {
  TEST_ASSERT_TRUE(qolValidDomain("ads.example.com", QOL_DOMAIN_MAX));
  TEST_ASSERT_TRUE(qolValidDomain("a-b.c-d.example.org", QOL_DOMAIN_MAX));
  TEST_ASSERT_TRUE(qolValidDomain("ADS.Example.COM", QOL_DOMAIN_MAX)); // case ok
}
void test_domain_invalid() {
  TEST_ASSERT_FALSE(qolValidDomain("", QOL_DOMAIN_MAX));
  TEST_ASSERT_FALSE(qolValidDomain("nodot", QOL_DOMAIN_MAX));
  TEST_ASSERT_FALSE(qolValidDomain(".leading.com", QOL_DOMAIN_MAX));
  TEST_ASSERT_FALSE(qolValidDomain("trailing.com.", QOL_DOMAIN_MAX));
  TEST_ASSERT_FALSE(qolValidDomain("double..dot.com", QOL_DOMAIN_MAX));
  TEST_ASSERT_FALSE(qolValidDomain("-bad.com", QOL_DOMAIN_MAX));
  TEST_ASSERT_FALSE(qolValidDomain("bad-.com", QOL_DOMAIN_MAX));
  TEST_ASSERT_FALSE(qolValidDomain("has space.com", QOL_DOMAIN_MAX));
  TEST_ASSERT_FALSE(qolValidDomain("under_score.com", QOL_DOMAIN_MAX));
  TEST_ASSERT_FALSE(qolValidDomain("<script>.com", QOL_DOMAIN_MAX));
}

static const char* const kHashCollisionDomains[] = {
  "first.example", "custom.example", "collision.example", "last.example"
};
static const uint64_t kHashCollisionValues[] = {3, 7, 7, 8};
static const char* testHashCollisionDomainAt(size_t i) {
  return kHashCollisionDomains[i];
}
void test_sorted_domain_hash_match_checks_full_name() {
  TEST_ASSERT_TRUE(qolSortedHashDomainContains(kHashCollisionValues, 4, 7,
      "collision.example", strlen("collision.example"), testHashCollisionDomainAt));
  TEST_ASSERT_FALSE(qolSortedHashDomainContains(kHashCollisionValues, 4, 7,
      "other.example", strlen("other.example"), testHashCollisionDomainAt));
}
static int matchesExampleSuffix(const char* suffix, size_t len) {
  return len == strlen("example.com") && memcmp(suffix, "example.com", len) == 0;
}
void test_domain_suffix_walk_matches_parent_not_sibling_or_tld() {
  TEST_ASSERT_TRUE(qolDomainSuffixWalk("ads.example.com", strlen("ads.example.com"),
      matchesExampleSuffix));
  TEST_ASSERT_FALSE(qolDomainSuffixWalk("ads.other.com", strlen("ads.other.com"),
      matchesExampleSuffix));
  TEST_ASSERT_FALSE(qolDomainSuffixWalk("com", strlen("com"),
      matchesExampleSuffix));
}

int main(int argc, char** argv) {
  UNITY_BEGIN();
  RUN_TEST(test_alias_name_valid);
  RUN_TEST(test_alias_name_invalid);
  RUN_TEST(test_alias_name_length);
  RUN_TEST(test_ipv4_valid);
  RUN_TEST(test_ipv4_invalid);
  RUN_TEST(test_ipv4_to_ipaddr_dword);
  RUN_TEST(test_mac_valid);
  RUN_TEST(test_mac_invalid);
  RUN_TEST(test_mac_zero_helper);
  RUN_TEST(test_version_parse);
  RUN_TEST(test_version_compare);
  RUN_TEST(test_domain_valid);
  RUN_TEST(test_domain_invalid);
  RUN_TEST(test_sorted_domain_hash_match_checks_full_name);
  RUN_TEST(test_domain_suffix_walk_matches_parent_not_sibling_or_tld);
  return UNITY_END();
}
