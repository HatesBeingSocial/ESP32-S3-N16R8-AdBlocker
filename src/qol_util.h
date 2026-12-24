#pragma once
// QoL helpers shared between the firmware and the host-side (native) tests.
// Plain C/C++ only — NO Arduino types — so test/native can compile this file
// unchanged. Everything here is pure validation/parsing; keep it that way.

#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---- client alias names ----
// 1..maxLen printable ASCII chars. Internal spaces allowed; leading/trailing
// whitespace rejected (names are trimmed on input anyway). TAB/CR/LF and
// other control chars rejected so a name can never break the line-based
// /aliases.cfg format or inject markup (the dashboard escapes on render too).
static inline int qolAliasNameValidLen(const char* s, size_t maxLen) {
  size_t n = strlen(s);
  if (n == 0 || n > maxLen) return 0;
  if (s[0] == ' ' || s[n - 1] == ' ') return 0;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c < 0x20 || c > 0x7E) return 0;
    if (c == '<' || c == '>') return 0;  // no markup in device names
  }
  return 1;
}
#define QOL_ALIAS_NAME_MAX 32
static inline int qolAliasNameValid(const char* s) {
  return qolAliasNameValidLen(s, QOL_ALIAS_NAME_MAX);
}

// ---- IPv4 dotted-quad ----
// Strict parse: exactly four 0-255 decimal octets, no leading zeros beyond "0"
// itself is allowed ("01" rejected to avoid octal confusion), nothing else.
static inline int qolParseIpv4(const char* s, uint32_t* outBE) {
  if (!s || !*s) return 0;
  uint32_t ip = 0;
  int part = 0, digits = 0, val = 0;
  for (const char* p = s; ; p++) {
    char c = *p;
    if (c >= '0' && c <= '9') {
      if (digits == 0 && c == '0' && p[1] >= '0' && p[1] <= '9') return 0;  // leading zero
      val = val * 10 + (c - '0');
      if (val > 255) return 0;
      digits++;
      if (digits > 3) return 0;
      continue;
    }
    if (c == '.' || c == '\0') {
      if (digits == 0) return 0;
      ip = (ip << 8) | (uint32_t)val;
      part++;
      val = 0; digits = 0;
      if (c == '\0') break;
      if (part > 3) return 0;
      continue;
    }
    return 0;
  }
  if (part != 4) return 0;
  if (outBE) *outBE = ip;
  return 1;
}

// Convert a big-endian IPv4 value (qolParseIpv4 output) to the uint32_t
// form Arduino's IPAddress uses: (uint32_t)IPAddress("a.b.c.d"). On
// little-endian targets that is the byte-reversed value, which is also
// what IPAddress(uint32_t).toString() expects back.
static inline uint32_t qolIpv4ToIpAddr(uint32_t be) {
  return ((be & 0xFFu) << 24) | ((be & 0xFF00u) << 8) |
         ((be >> 8) & 0xFF00u) | (be >> 24);
}

// ---- MAC address "aa:bb:cc:dd:ee:ff" (any case) ----
static inline int qolHexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}
// Returns 1 and fills out[6] on success. Rejects all-zero MACs (those mean
// "ARP lookup failed" in this firmware — never a real identity).
static inline int qolParseMac(const char* s, uint8_t out[6]) {
  if (!s) return 0;
  int nonzero = 0;
  for (int i = 0; i < 6; i++) {
    int hi = qolHexNibble(s[i * 3]);
    int lo = qolHexNibble(s[i * 3 + 1]);
    if (hi < 0 || lo < 0) return 0;
    if (i < 5 && s[i * 3 + 2] != ':') return 0;
    out[i] = (uint8_t)((hi << 4) | lo);
    if (out[i]) nonzero = 1;
  }
  if (s[17] != '\0') return 0;
  return nonzero;
}
static inline int qolMacIsZero(const uint8_t m[6]) {
  uint8_t acc = 0;
  for (int i = 0; i < 6; i++) acc |= m[i];
  return acc == 0;
}

// ---- dotted-numeric firmware version compare ----
// Parses leading "1.2.3" (optional leading 'v', optional -suffix ignored).
// Returns 1 on success; missing components count as 0. Comparison ignores
// suffixes: "1.4.0-s3" == "v1.4.0".
static inline int qolParseVersion(const char* s, int v[3]) {
  if (!s) return 0;
  if (*s == 'v' || *s == 'V') s++;
  v[0] = v[1] = v[2] = 0;
  int idx = 0, digits = 0;
  for (const char* p = s; *p && idx < 3; p++) {
    if (*p >= '0' && *p <= '9') {
      v[idx] = v[idx] * 10 + (*p - '0');
      digits++;
    } else if (*p == '.') {
      if (digits == 0) return 0;
      idx++; digits = 0;
      if (idx >= 3) break;
    } else {
      break;  // '-' suffix or anything else ends the numeric part
    }
  }
  if (digits == 0 && idx == 0) return 0;   // no digits at all
  return 1;
}
// -1/0/1 like strcmp, on the numeric dotted parts only.
static inline int qolVersionCompare(const char* a, const char* b) {
  int va[3], vb[3];
  int pa = qolParseVersion(a, va), pb = qolParseVersion(b, vb);
  if (!pa && !pb) return 0;
  if (!pa) return -1;
  if (!pb) return 1;
  for (int i = 0; i < 3; i++) {
    if (va[i] < vb[i]) return -1;
    if (va[i] > vb[i]) return 1;
  }
  return 0;
}

// ---- domain name validation (backup restore of custom blocklist) ----
// Lowercase-insensitive input; validates the canonical form the firmware
// stores: labels of [a-z0-9-], dots between, total <= maxLen, must contain
// at least one dot, no leading/trailing dot or hyphen in a label.
static inline int qolValidDomain(const char* s, size_t maxLen) {
  size_t n = strlen(s);
  if (n < 3 || n > maxLen) return 0;
  int dots = 0, labelLen = 0;
  for (size_t i = 0; i < n; i++) {
    char c = s[i];
    if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    if (c == '.') {
      if (labelLen == 0) return 0;          // empty label / leading dot
      if (s[i - 1] == '-') return 0;        // label ends with '-'
      dots++; labelLen = 0;
      continue;
    }
    int ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
    if (!ok) return 0;
    if (labelLen == 0 && c == '-') return 0;  // label starts with '-'
    labelLen++;
    if (labelLen > 63) return 0;
  }
  if (labelLen == 0) return 0;              // trailing dot
  if (s[n - 1] == '-') return 0;
  return dots >= 1;
}
#define QOL_DOMAIN_MAX 253

#ifdef __cplusplus
}

template <typename DomainAt>
static inline int qolSortedHashDomainContains(const uint64_t* hashes, size_t count,
                                              uint64_t hash, const char* domain,
                                              size_t domainLen, DomainAt domainAt) {
  size_t lo = 0, hi = count;
  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (hashes[mid] < hash) lo = mid + 1;
    else hi = mid;
  }
  for (size_t i = lo; i < count && hashes[i] == hash; i++) {
    const char* stored = domainAt(i);
    if (strlen(stored) == domainLen && memcmp(stored, domain, domainLen) == 0) return 1;
  }
  return 0;
}

template <typename MatchSuffix>
static inline int qolDomainSuffixWalk(const char* domain, size_t domainLen,
                                     MatchSuffix matchSuffix) {
  const char* suffix = domain;
  size_t remaining = domainLen;
  while (remaining > 0) {
    if (matchSuffix(suffix, remaining)) return 1;
    const char* dot = (const char*)memchr(suffix, '.', remaining);
    if (!dot) break;
    size_t consumed = (size_t)(dot - suffix) + 1;
    remaining -= consumed;
    suffix = dot + 1;
    if (!memchr(suffix, '.', remaining)) break;
  }
  return 0;
}
#endif
