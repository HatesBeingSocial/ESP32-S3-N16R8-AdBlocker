// S3 AdBlock - DNS ad-blocker + web dashboard for the ESP32-S3 (N16R8:
// 16 MB flash + 8 MB octal PSRAM).
//
// Blocklist = sorted 40-bit FNV-1a hashes in flash, binary-searched.
// A Bloom filter in RAM (internal SRAM or PSRAM by size) skips flash for
// the vast majority of
// non-blocked queries. Collected/retained data (query log, query stats,
// client table) lives in PSRAM; the hash table itself stays on flash.
//
// Design notes:
//  - BOOT button is GPIO0 (a strapping pin): WiFi reset is a 5 s press
//    while running; hold at power-on enters ROM download mode.
//  - Async upstream forwarding handles multiple concurrent queries;
//    TCP DNS on port 53 for truncated/DNSSEC fallback.
//  - Dashboard at http://s3adblock.local with Basic Auth (salted SHA-256
//    verifier, default admin/admin) + CSRF token + brute-force brake.
//  - All upstream DNS is plain UDP :53 (named presets: Cloudflare,
//    Google, AdGuard, Quad9, OpenDNS, Mullvad, router, custom).
//  - Signed blocklist updates (ECDSA P-256, optional enforcement).
//
// Feature list:
//  - Bloom filter pre-filter + small hot-domain cache
//  - AAAA sinkhole (blocked IPv6 queries answered with ::, not leaked)
//  - TCP DNS on port 53
//  - Network OTA gated by a derived password (shown on the dashboard)
//  - Configurable upstream DNS presets (persisted in /upstream.cfg)
//  - Pause/resume blocking (Pi-hole-style disable with auto-resume)
//  - Client table with LRU eviction + persistent MAC/IP aliases
//  - Decoupled ban storage (independent of client table)
//  - DNS rewrites (A/AAAA answers, CNAME aliases, expiring, SNTP-gated)
//  - Per-domain query stats + ring-buffer query log (PSRAM)
//  - JSON config backup/restore (secrets excluded, validated, staged writes)
//  - WebUI reboot + typed-confirmation factory reset (blocklist/OTA kept)
//  - Manual firmware update check against GitHub releases
//  - BOOT-button WiFi reset + robust captive portal (scan, TX-power popup)
//  - TX-power selection 2-19.5 dBm + WiFi power-save toggle
//  - Optional static IP for the device itself
//  - Optional DHCP server (hands out the S3 as DNS for plug-and-play)
//  - Upstream reply validation (source + txid) + sorted-list validation
//  - Idle-gated remote blocklist fetch (deferred until DNS is quiet;
//    the download itself still blocks DNS - schedule off-peak)
//  - HTTPS with redirect-following for remote blocklist (no CA verification;
//    bad/empty feeds rejected, live list kept on failure)
//  - millis() wraparound-safe timing
//  - Blocklist v1 format with header validation (magic + version + hash_bytes)
//  - ETag/Cache-Control for dashboard HTML
//  - Logging macros (silence with -DNDEBUG)
//  - Custom domains sorted + binary-searched
//  - 1232-byte DNS buffer (handles EDNS-sized responses)
//  - parseQuery with robust bounds checking
//  - No delay(1) in loop (removed throughput cap)
//  - Dead Dev.label field removed

#include <Arduino.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <WiFiServer.h>
#include <LittleFS.h>
#include <ESPmDNS.h>
#include <WebServer.h>
#include <Update.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>
#include <ArduinoOTA.h>
#include "esp_heap_caps.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_task_wdt.h"
#include "lwip/etharp.h"
#include "lwip/netif.h"
#include "mbedtls/sha256.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/bignum.h"
#include "mbedtls/version.h"
#include <ArduinoJson.h>
#include <time.h>
#include <errno.h>
#include <strings.h>
#include "secrets.h"
#include "dashboard_html.h"
#include "blocklist_pubkey.h"
#include "aliases.h"
#include "qol_util.h"

// ---- config ----
static const IPAddress UPSTREAM_FALLBACK(1, 1, 1, 1);  // Cloudflare (compile-time fallback)
static IPAddress upstreamDns;            // runtime upstream, see upstreamApply()
static const uint16_t DNS_PORT = 53;
static const uint16_t DHCP_PORT = 67;
static const char* BLOCKLIST_PATH = "/blocklist.bin";
static const char* BLOCKLIST_SIG_PATH = "/blocklist.sig";  // DER ECDSA P-256 over the .bin
static const size_t MAX_SIG_SIZE = 256;
static const int HASH_BYTES = 5;
static const uint64_t HASH_MASK = (1ULL << (HASH_BYTES * 8)) - 1;
static const int DNS_BUF_SIZE = 1232;       // RFC 6891 max UDP DNS payload
static const int DNS_QSTORE = 300;          // max stored query prefix for SERVFAIL replies
static const int MAX_PENDING = 32;          // concurrent outstanding upstream queries
static const int MAX_CLIENTS = 96;
static const int MAX_CUSTOM = 200;
static const int MAX_BAN = 32;
static const int MAX_DHCP_LEASES = 32;
static const uint32_t UPSTREAM_TIMEOUT_MS = 2000;
#ifndef BOOT_PIN
#define BOOT_PIN 0                                   // S3 DevKitC-1 BOOT button (strapping pin)
#endif
static const uint32_t BOOT_RESET_HOLD_MS = 5000;     // long-press to wipe saved WiFi
static const uint32_t REMOTE_FETCH_IDLE_MS = 3000;  // only fetch when DNS idle this long
static const char* FIRMWARE_VERSION = "1.4.1-s3";
// ETag must change whenever the dashboard HTML changes - keying it on the
// firmware version alone served stale JS for a full hour after reflashes
// that didn't bump the version. Hash the page content (FNV-1a) once.
static String dashboardEtag() {
  static String etag;
  if (etag.length()) return etag;
  uint32_t h = 2166136261u;
  for (const char* p = dashboard_page::kPage; pgm_read_byte(p); p++) {
    h ^= pgm_read_byte(p); h *= 16777619u;
  }
  etag = String("s3adb-") + FIRMWARE_VERSION + "-" + String(h, HEX);
  return etag;
}

// ---- upstream resolver (named presets / router / custom) ----
// Allowed lookups forward to the selected resolver. Presets are well-known
// public DNS services; "router" uses the DHCP-provided DNS (or gateway),
// "custom" uses a dashboard-set IPv4. Persisted in /upstream.cfg (preset key,
// "router", or IPv4; absent = built-in default = first preset).
struct DnsPreset { const char* key; const char* label; const char* ip; };
static const DnsPreset DNS_PRESETS[] = {
  {"cf",       "Cloudflare",          "1.1.1.1"},
  {"cfam",     "Cloudflare Family",   "1.1.1.3"},
  {"cfmal",    "Cloudflare (malware)","1.1.1.2"},
  {"google",   "Google",              "8.8.8.8"},
  {"adguard",  "AdGuard DNS",         "94.140.14.14"},
  {"adgfam",   "AdGuard Family",      "94.140.15.15"},
  {"quad9",    "Quad9",               "9.9.9.9"},
  {"opendns",  "OpenDNS",             "208.67.222.222"},
  {"mullvad",  "Mullvad",             "194.242.2.2"},
};
static const int NUM_DNS_PRESETS = sizeof(DNS_PRESETS) / sizeof(DNS_PRESETS[0]);
enum UpstreamMode { UP_BUILTIN, UP_ROUTER, UP_CUSTOM, UP_PRESET };
static UpstreamMode upstreamMode = UP_BUILTIN;
static uint8_t upstreamPreset = 0;
static IPAddress upstreamSaved;
static const char* upstreamSource = "Cloudflare";

static int dnsPresetFind(const String& key) {
  for (int i = 0; i < NUM_DNS_PRESETS; i++)
    if (key == DNS_PRESETS[i].key) return i;
  return -1;
}

static bool usableResolver(const IPAddress& ip) {
  return (uint32_t)ip != 0 && (uint32_t)ip != 0xFFFFFFFF;
}
// Point the STA interface's own DNS at the configured upstream resolver.
// DHCP DNS is often a gateway proxy that may not answer (seen with the
// Windows mobile hotspot), which silently breaks fwcheck / blocklist fetch /
// OTA even though client DNS keeps working. esp_netif accepts this whether
// or not the interface is up, so it's safe to call from upstreamApply().
// Static IP for the device's own STA link - independent of dhcpEnabled,
// which is the DHCP *server* for other clients. Declared early: applyStaDns
// (above) consults staticDns when picking the device's own resolver.
bool staticIpOn = false;
IPAddress staticIp, staticGw, staticMask, staticDns;
static void applyStaDns() {
  // With a static IP the user picked the link's DNS explicitly - honor it.
  // Otherwise the device's own lookups follow the resolver it serves clients.
  IPAddress dns = (staticIpOn && staticDns != IPAddress(0, 0, 0, 0)) ? staticDns : upstreamDns;
  if (dns == IPAddress(0, 0, 0, 0)) return;
  esp_netif_t* sta = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
  if (!sta) return;
  esp_netif_dns_info_t d;
  memset(&d, 0, sizeof(d));
  d.ip.type = ESP_IPADDR_TYPE_V4;
  d.ip.u_addr.ip4.addr = esp_ip4addr_aton(dns.toString().c_str());
  esp_netif_set_dns_info(sta, ESP_NETIF_DNS_MAIN, &d);
}
static void upstreamApply() {
  const IPAddress self = WiFi.localIP();
  if (upstreamMode == UP_PRESET && upstreamPreset < NUM_DNS_PRESETS) {
    IPAddress ip; ip.fromString(DNS_PRESETS[upstreamPreset].ip);
    if (usableResolver(ip) && ip != self) {
      upstreamDns = ip; upstreamSource = DNS_PRESETS[upstreamPreset].label;
    } else {
      upstreamDns = UPSTREAM_FALLBACK; upstreamSource = "Cloudflare";
    }
  } else if (upstreamMode == UP_CUSTOM && usableResolver(upstreamSaved) && upstreamSaved != self) {
    upstreamDns = upstreamSaved; upstreamSource = "custom";
  } else if (upstreamMode == UP_ROUTER) {
    const IPAddress dhcp = WiFi.dnsIP(), gw = WiFi.gatewayIP();
    if (usableResolver(dhcp) && dhcp != self) { upstreamDns = dhcp; upstreamSource = "router (dhcp)"; }
    else if (usableResolver(gw) && gw != self) { upstreamDns = gw; upstreamSource = "router (gateway)"; }
    else { upstreamDns = UPSTREAM_FALLBACK; upstreamSource = "Cloudflare"; }
  } else {
    upstreamDns = UPSTREAM_FALLBACK; upstreamSource = "Cloudflare";
  }
  applyStaDns();
}
static void upstreamLoad() {
  upstreamMode = UP_BUILTIN;
  upstreamPreset = 0;
  File f = LittleFS.open("/upstream.cfg", "r");
  if (f) {
    String l = f.readStringUntil('\n'); l.trim(); f.close();
    IPAddress ip;
    int p = dnsPresetFind(l);
    if (l == "router") upstreamMode = UP_ROUTER;
    else if (p >= 0) { upstreamPreset = (uint8_t)p; upstreamMode = UP_PRESET; }
    else if (l.length() && ip.fromString(l) && usableResolver(ip)) {
      upstreamSaved = ip; upstreamMode = UP_CUSTOM;
    }
  }
  upstreamDns = UPSTREAM_FALLBACK;
  upstreamApply();
}
static void upstreamSave() {
  if (upstreamMode == UP_BUILTIN) { LittleFS.remove("/upstream.cfg"); return; }
  File f = LittleFS.open("/upstream.cfg", "w");
  if (!f) return;
  if (upstreamMode == UP_ROUTER) f.println("router");
  else if (upstreamMode == UP_PRESET && upstreamPreset < NUM_DNS_PRESETS)
    f.println(DNS_PRESETS[upstreamPreset].key);
  else f.println(upstreamSaved.toString());
  f.close();
}

// ---- WiFi TX power & thermal configuration ----
struct TxPowerOpt {
  const char* label;
  wifi_power_t power;
};
static const TxPowerOpt TX_POWER_TABLE[] = {
  { "2",    WIFI_POWER_2dBm },
  { "5",    WIFI_POWER_5dBm },
  { "8.5",  WIFI_POWER_8_5dBm },
  { "11",   WIFI_POWER_11dBm },
  { "13",   WIFI_POWER_13dBm },
  { "15",   WIFI_POWER_15dBm },
  { "17",   WIFI_POWER_17dBm },
  { "18.5", WIFI_POWER_18_5dBm },
  { "19.5", WIFI_POWER_19_5dBm }
};
static const int NUM_TX_POWER_OPTS = sizeof(TX_POWER_TABLE) / sizeof(TX_POWER_TABLE[0]);
// Default TX power. The C3 SuperMini build used 8.5 dBm (antenna + thermal
// quirks of that board); an S3 DevKitC-1 style board has neither problem and
// a PCB-antenna board at 8.5 dBm gives noticeably worse range/retries.
#ifndef DEFAULT_TX_POWER
#define DEFAULT_TX_POWER "15"
#endif
static String txPowerSetting = DEFAULT_TX_POWER;

static bool applyTxPower(const String& p) {
  for (int i = 0; i < NUM_TX_POWER_OPTS; i++) {
    if (p == TX_POWER_TABLE[i].label) {
      txPowerSetting = p;
      WiFi.setTxPower(TX_POWER_TABLE[i].power);
      return true;
    }
  }
  return false;
}
static void loadTxPowerCfg() {
  File f = LittleFS.open("/txpower.cfg", "r");
  if (!f) {
    applyTxPower(DEFAULT_TX_POWER);
    return;
  }
  String p = f.readStringUntil('\n'); p.trim();
  f.close();
  if (!applyTxPower(p)) {
    applyTxPower(DEFAULT_TX_POWER);
  }
}
static void saveTxPowerCfg() {
  File f = LittleFS.open("/txpower.cfg", "w");
  if (!f) return;
  f.println(txPowerSetting);
  f.close();
}

// ---- WiFi power-save (modem sleep) configuration ----
// MIN_MODEM naps the radio between beacons (cooler, less power) but some
// APs (notably TP-Link with weak RSSI / low TX) answer with retried frames
// that show up as "CCMP replay detected" and eventually drop the link.
// NONE keeps the radio awake: warmer, but far more stable. Persisted in
// /wifips.cfg ("min" or "none"), dashboard-tunable, defaults to "min"
// to preserve the documented thermal behaviour.
static String wifiPsSetting = "min";

static bool applyWifiPs(const String& p) {
  if (p == "none") {
    wifiPsSetting = "none";
    WiFi.setSleep(WIFI_PS_NONE);
    return true;
  }
  if (p == "min") {
    wifiPsSetting = "min";
    WiFi.setSleep(WIFI_PS_MIN_MODEM);
    return true;
  }
  return false;
}
static void loadWifiPsCfg() {
  File f = LittleFS.open("/wifips.cfg", "r");
  if (!f) { wifiPsSetting = "min"; return; }
  String p = f.readStringUntil('\n'); p.trim(); p.toLowerCase();
  f.close();
  if (p != "none" && p != "min") p = "min";
  wifiPsSetting = p;
}
static void saveWifiPsCfg() {
  File f = LittleFS.open("/wifips.cfg", "w");
  if (!f) return;
  f.println(wifiPsSetting);
  f.close();
}

// ---- logging ----
#ifdef NDEBUG
#define LOG(...) ((void)0)
#define LOGN(...) ((void)0)
#else
#define LOG(...) Serial.printf(__VA_ARGS__)
#define LOGN(...) Serial.println(__VA_ARGS__)
#endif

// ---- forward declarations ----
WebServer web(80);
static const char* COLLECTED_HEADERS[] = {"Authorization", "If-None-Match", "Origin", "Referer", "X-CSRF-Token", "Cookie"};
String updateUrl, updateStatus = "never";
uint32_t updateIntervalH = 24, lastCheckMs = 0;
static uint32_t lastDnsActivityMs = 0;
bool dhcpEnabled = false;
static void saveStaticIpCfg();
static void applyStaticIpCfg();
static void resetStaticIpToDhcp();

// ---- clock (SNTP) + timezone offset for the DNS query log ----
// The S3 has no RTC: SNTP syncs once WiFi is up; until then time() returns
// ~boot uptime and log dates show "-". tzOffsetMin is minutes EAST of UTC,
// persisted in /tz.cfg; it is applied to the SNTP TZ string AND sent to the
// dashboard so displayed dates match the user's locale.
static int32_t tzOffsetMin = 0;
static bool sntpStarted = false;
static void loadTzCfg() {
  File f = LittleFS.open("/tz.cfg", "r");
  if (!f) return;
  String l = f.readStringUntil('\n'); l.trim(); f.close();
  tzOffsetMin = l.toInt();
}
static void saveTzCfg() {
  File f = LittleFS.open("/tz.cfg.tmp", "w");
  if (!f) return;
  f.print(tzOffsetMin); f.close();
  LittleFS.rename("/tz.cfg.tmp", "/tz.cfg");
}
static void sntpApply() {
  if (sntpStarted || WiFi.status() != WL_CONNECTED) return;
  // configTime takes seconds EAST of UTC (it negates internally for POSIX TZ).
  configTime((long)tzOffsetMin * 60, 0, "pool.ntp.org", "time.google.com", "time.cloudflare.com");
  sntpStarted = true;
  LOG("[time] SNTP started (UTC%+d min)\n", (int)tzOffsetMin);
}

// ---- scheduled reboot (Settings -> Scheduled reboot) ----
// rbMode: 0=off, 1=daily, 2=weekly. rbDay: 0=Sunday..6=Saturday (weekly only).
// rbMin: minutes past local midnight. rbFiredSlot: the minute-slot that
// already fired, persisted so a reboot inside the fire minute can't loop.
// /rb.cfg stores "mode day min firedSlot"; firedSlot is -1 until first fire.
static int rbMode = 0, rbDay = 0, rbMin = 4 * 60, rbFiredSlot = -1;
static void loadRbCfg() {
  File f = LittleFS.open("/rb.cfg", "r");
  if (!f) return;
  String l = f.readStringUntil('\n'); l.trim(); f.close();
  int m = 0, d = 0, t = 4 * 60, fired = -1;
  sscanf(l.c_str(), "%d %d %d %d", &m, &d, &t, &fired);
  rbMode = (m == 1 || m == 2) ? m : 0;
  rbDay = (d >= 0 && d <= 6) ? d : 0;
  rbMin = (t >= 0 && t < 1440) ? t : 4 * 60;
  rbFiredSlot = fired;
}
static void saveRbCfg() {
  File f = LittleFS.open("/rb.cfg.tmp", "w");
  if (!f) return;
  f.print(rbMode); f.print(' '); f.print(rbDay); f.print(' ');
  f.print(rbMin); f.print(' '); f.print(rbFiredSlot); f.close();
  LittleFS.rename("/rb.cfg.tmp", "/rb.cfg");
}
static String rbTimeStr() {
  char b[6];
  snprintf(b, sizeof(b), "%02d:%02d", rbMin / 60, rbMin % 60);
  return b;
}
// Local wall-clock helpers: epoch + tz offset -> minutes into day / week.
// Day 0 of the epoch was a Thursday, so (days + 4) % 7 gives 0=Sunday.
static void rbLocalParts(int64_t le, int32_t& todMin, int32_t& dow) {
  todMin = (int32_t)((le / 60) % 1440);
  dow = (int32_t)(((le / 86400) + 4) % 7);
}
// Seconds until the next scheduled fire, or -1 when off / clock unsynced.
static int32_t rbNextInSec() {
  if (!rbMode || (uint32_t)time(nullptr) < 1600000000UL) return -1;
  int64_t le = (int64_t)time(nullptr) + (int64_t)tzOffsetMin * 60;
  int32_t tod, dow; rbLocalParts(le, tod, dow);
  int32_t delta;  // minutes until fire
  if (rbMode == 1) {
    delta = rbMin - tod;
    if (delta <= 0) delta += 1440;
  } else {
    int32_t nowWeek = dow * 1440 + tod;
    int32_t tgtWeek = ((rbDay - dow + 7) % 7) * 1440 + rbMin;
    delta = tgtWeek - nowWeek;
    if (delta <= 0) delta += 10080;
  }
  return delta * 60 - (int32_t)(le % 60);
}

// ---- WiFi scan (dashboard SSID picker) ----
// Async scan: /wifiscan starts one when idle (or ?rescan=1 forces a new one),
// reports "scanning" while WiFi.scanComplete() < 0, then caches the sorted
// JSON result so repeat polls don't rebuild it.
static int wifiScanState = 0;        // 0 idle, 1 scanning, 2 done, 3 error
static String wifiScanResult;
// Captive-portal saved-network recovery: hint shown/prefilled in portalPage,
// portalAutoTried = saved creds were attempted and rejected.
static String portalSsidHint;
static bool portalAutoTried = false;

// ---- firmware update check (manual, GitHub releases API) ----
// Latest release tag seen, human-readable state for the dashboard, and when
// the last check ran. "unknown" until the first manual check - the device
// never claims to be up to date without a successful check.
String fwLatestTag;
String fwCheckState = "unknown";   // unknown | available | current | error
String fwCheckMsg;
uint32_t fwCheckMs = 0;
static const char* FW_RELEASE_API =
    "https://api.github.com/repos/HatesBeingSocial/ESP32-S3-N16R8-AdBlocker/releases/latest";

// ---- blocking pause (Pi-hole-style "disable for a while") ----
static bool blockingOn = true;
static uint32_t resumeAt = 0;  // millis() to auto-resume; 0 = paused indefinitely
static void saveDhcpCfg();
static void saveWifiCfg(const String& ssid, const String& pass);
static bool requestBlocklistUpdate(const String& url);
static void saveUpdateCfg();

static size_t fsTotalCached = 0, fsUsedCached = 0;
static uint32_t fsUsageSampleMs = 0;
static bool fsUsageDirty = true;
static void updateFsUsageCache() {
  uint32_t now = millis();
  if (!fsUsageDirty && (uint32_t)(now - fsUsageSampleMs) < 60000UL) return;
  fsTotalCached = LittleFS.totalBytes();
  fsUsedCached = LittleFS.usedBytes();
  fsUsageSampleMs = now;
  fsUsageDirty = false;
}

// ---- hashing ----------
static uint64_t fnv64(const char* s, size_t n) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 0x100000001b3ULL; }
  return h;
}
static inline uint64_t fnv40(const char* s, size_t n) { return fnv64(s, n) & HASH_MASK; }

// ---- blocklist (flash hash table + RAM bloom filter) ----
static const uint8_t BL_MAGIC[4] = {'C','A','D','B'};
static const uint8_t BL_VERSION = 1;
static const int BL_HEADER_SIZE = 20;

File blocklist;
uint32_t numHashes = 0;
uint32_t hashTableOffset = 0;       // offset in file where sorted hashes begin

uint8_t* bloomFilter = nullptr;     // RAM bloom filter (PSRAM-built or legacy SRAM/PSRAM)
uint32_t bloomBits = 0;
uint8_t bloomK = 0;
static bool bloomInPsram = false;
static bool bloomFromH40 = false;   // true when built in PSRAM from splitmix64(h40)

// Legacy embedded-bloom placement: internal SRAM when small enough with the
// WiFi/TLS reserve intact; otherwise spill to PSRAM.
// When the blocklist file omits the embedded bloom (bloom_bits == 0, default),
// buildPsramBloomFromFlash() allocates a PSRAM-only bloom (up to 2 MB, ~1% FPR
// target) directly from the sorted 40-bit flash hash table — zero bloom bytes
// on LittleFS.
static const size_t BLOOM_INTERNAL_MAX = 192 * 1024;     // hard cap for SRAM bloom
static const size_t BLOOM_INTERNAL_RESERVE = 96 * 1024;  // keep free for WiFi/TLS
static const size_t BLOOM_PSRAM_MAX_BYTES = 2UL * 1024 * 1024;     // 2 MB cap (16M bits)
static const size_t BLOOM_PSRAM_RESERVE_BYTES = 1UL * 1024 * 1024; // keep >= 1 MB PSRAM free

static inline uint64_t splitmix64(uint64_t x) {
  x += 0x9e3779b97f4a7c15ULL;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31);
}

static uint32_t pickPsramBloomBits(uint32_t nh) {
  if (nh == 0) return 0;
  size_t avail = heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (avail <= BLOOM_PSRAM_RESERVE_BYTES) return 0;
  size_t budget = avail - BLOOM_PSRAM_RESERVE_BYTES;
  if (budget > BLOOM_PSRAM_MAX_BYTES) budget = BLOOM_PSRAM_MAX_BYTES;
  uint64_t maxBits = (uint64_t)budget * 8ULL;
  // Largest power of two that fits in budget
  uint64_t capBits = 1ULL;
  while ((capBits << 1) <= maxBits && (capBits << 1) <= (1ULL << 25)) capBits <<= 1;
  if (capBits < 1024ULL) return 0;
  // Optimal bits for ~1% FPR: -n * ln(0.01) / (ln(2)^2) ~= 9.585 * n
  double need = (double)nh * 9.585058377;
  uint64_t bits = 1024ULL;
  while ((double)bits < need && bits < capBits) bits <<= 1;
  return (uint32_t)bits;
}

static uint8_t optimalBloomK(uint32_t nh, uint32_t bits) {
  if (nh == 0 || bits == 0) return 0;
  long k = lround(((double)bits / (double)nh) * 0.6931471805599453);
  if (k < 1) k = 1;
  if (k > 16) k = 16;
  return (uint8_t)k;
}

static uint8_t* allocBloom(size_t bytes) {
  const uint32_t intCaps = MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT;
  if (bytes <= BLOOM_INTERNAL_MAX &&
      heap_caps_get_largest_free_block(intCaps) >= bytes + BLOOM_INTERNAL_RESERVE) {
    bloomInPsram = false;
    return (uint8_t*)heap_caps_malloc(bytes, intCaps);
  }
  bloomInPsram = true;
  return (uint8_t*)heap_caps_malloc(bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
}

// ---- bloom observability (feet on the ground) ----
// Per-suffix counters: every parent suffix does one bloom check.
// bloomMisses = filter said "definitely not in list" -> flash skipped.
// flashChecks = bloom said "maybe" -> flash binary search ran.
static uint32_t bloomChecks = 0;
static uint32_t bloomMisses = 0;
static uint32_t flashChecks = 0;
static float bloomFprTheory = 0;  // (1 - e^(-k*n/m))^k at load time

static float bloomTheoryFpr(uint32_t n, uint32_t m, uint8_t k) {
  if (n == 0 || m == 0 || k == 0) return 0;
  float x = (float)k * (float)n / (float)m;
  // 1 - e^-x, guarded (x small here so expf is safe)
  float p = 1.0f - expf(-x);
  if (p <= 0) return 0;
  return powf(p, (float)k);
}

static bool bloomMayContain(uint64_t h64) {
  if (!bloomFilter || bloomBits == 0 || bloomK == 0) return true; // fail open -> check flash
  uint32_t h1 = (uint32_t)(h64 & 0xFFFFFFFF);
  uint32_t h2 = (uint32_t)(h64 >> 32);
  if (h2 == 0) h2 = 0xFFFFFFFF;
  // 64-bit intermediate so the position matches tools/build_blocklist.py
  // (Python ints don't wrap) for ANY bloom size. The old 32-bit
  // (h1 + i*h2) % bloomBits only agreed for power-of-two sizes; any other
  // size silently produced false negatives (blocked domains let through).
  const bool pow2 = (bloomBits & (bloomBits - 1)) == 0;
  for (uint8_t i = 0; i < bloomK; i++) {
    uint64_t sum = (uint64_t)h1 + (uint64_t)i * h2;
    uint32_t pos = pow2 ? (uint32_t)(sum & (bloomBits - 1)) : (uint32_t)(sum % bloomBits);
    if (!(bloomFilter[pos >> 3] & (1 << (pos & 7)))) return false;
  }
  return true;
}

static bool inFlash(uint64_t h) {
  if (!blocklist || numHashes == 0) return false;
  int32_t lo = 0, hi = (int32_t)numHashes - 1;
  uint8_t b[HASH_BYTES];
  while (lo <= hi) {
    int32_t mid = (lo + hi) >> 1;
    if (!blocklist.seek(hashTableOffset + (uint32_t)mid * HASH_BYTES)) return false;
    if (blocklist.read(b, HASH_BYTES) != HASH_BYTES) return false;
    uint64_t v = 0;
    for (int k = 0; k < HASH_BYTES; k++) v |= (uint64_t)b[k] << (8 * k);
    if (v < h) lo = mid + 1;
    else if (v > h) hi = mid - 1;
    else return true;
  }
  return false;
}

// ---- small direct-mapped flash-result cache (hot domains) ----
// The flash list only changes via reopenBlocklist(), which clears this.
// Custom domains change at runtime, so they are checked before the cache.
static const int FLASH_CACHE_SIZE = 256;  // must be power of 2
static uint8_t cacheKey[256][5];
static uint8_t cacheRes[256];
static uint8_t cacheValid[256];
static void cacheClear() { memset(cacheValid, 0, sizeof(cacheValid)); }
static inline void packHash40(uint64_t h, uint8_t* b) {
  for (int k = 0; k < HASH_BYTES; k++) { b[k] = (uint8_t)h; h >>= 8; }
}
static bool inFlashCached(uint64_t h) {
  uint32_t slot = (uint32_t)h & (FLASH_CACHE_SIZE - 1);
  if (cacheValid[slot]) {
    uint8_t want[HASH_BYTES];
    packHash40(h, want);
    bool same = true;
    for (int k = 0; k < HASH_BYTES; k++)
      if (cacheKey[slot][k] != want[k]) { same = false; break; }
    if (same) return cacheRes[slot] != 0;
  }
  bool res = inFlash(h);
  cacheValid[slot] = 1;
  cacheRes[slot] = res ? 1 : 0;
  packHash40(h, cacheKey[slot]);
  return res;
}

// ---- custom domains (sorted for binary search) ----
String customDom[MAX_CUSTOM];
uint64_t customHash[MAX_CUSTOM];  // kept sorted
int numCustom = 0;
enum DomainRuleResult : uint8_t {
  RULE_OK, RULE_INVALID, RULE_DUPLICATE, RULE_FULL, RULE_NOT_FOUND, RULE_SAVE_FAILED
};

static String normalizeRuleDomain(String d) {
  d.trim(); d.toLowerCase();
  if (d.startsWith("www.")) d = d.substring(4);
  return d;
}
static bool saveDomainList(const char* path, const String* domains, int count) {
  String tmp = String(path) + ".tmp";
  File f = LittleFS.open(tmp, "w");
  if (!f) return false;
  for (int i = 0; i < count; i++) f.println(domains[i]);
  bool ok = !f.getWriteError();
  f.close();
  if (!ok || !LittleFS.rename(tmp, path)) {
    LittleFS.remove(tmp);
    return false;
  }
  return true;
}

static void sortCustom() {
  for (int i = 1; i < numCustom; i++) {
    uint64_t h = customHash[i]; String d = customDom[i];
    int j = i - 1;
    while (j >= 0 && customHash[j] > h) { customHash[j+1] = customHash[j]; customDom[j+1] = customDom[j]; j--; }
    customHash[j+1] = h; customDom[j+1] = d;
  }
}
static bool inCustom(const char* domain, size_t len) {
  return qolSortedHashDomainContains(customHash, (size_t)numCustom, fnv40(domain, len),
      domain, len, [](size_t i) { return customDom[i].c_str(); });
}

// ---- isBlocked: check domain + parent suffixes, bloom-pre-filtered ----
// Walks parent suffixes: ads.x.example -> x.example -> example.
// Stops before the bare TLD (a block on "com" would break everything).
// why (optional out): 1 = custom domain, 2 = blocklist entry.
static bool isBlocked(const char* domain, size_t dlen, uint8_t* why = nullptr) {
  if (!numCustom && !numHashes) return false;  // nothing can match - skip the walk
  const char* p = domain;
  size_t remaining = dlen;
  while (remaining > 0) {
    uint64_t h64 = fnv64(p, remaining);
    uint64_t h40 = h64 & HASH_MASK;
    bloomChecks++;
    bool checkFlash = bloomMayContain(bloomFromH40 ? splitmix64(h40) : h64);  // false = definitely not in list, skip flash
    if (checkFlash) flashChecks++;
    else bloomMisses++;
    // Custom domains are NOT in the bloom filter - they must be checked
    // unconditionally, otherwise a custom block is silently ignored.
    if (inCustom(p, remaining)) { if (why) *why = 1; return true; }
    if (checkFlash && inFlashCached(h40)) { if (why) *why = 2; return true; }
    const char* dot = (const char*)memchr(p, '.', remaining);
    if (!dot) break;
    size_t consumed = (size_t)(dot - p) + 1;
    remaining -= consumed;
    p = dot + 1;
    if (!memchr(p, '.', remaining)) break;  // don't test bare TLD
  }
  return false;
}

// ---- persistence: custom domains ----
static void loadCustom() {
  numCustom = 0;
  File f = LittleFS.open("/custom.txt", "r");
  if (!f) return;
  while (f.available() && numCustom < MAX_CUSTOM) {
    String l = normalizeRuleDomain(f.readStringUntil('\n'));
    if (qolValidDomain(l.c_str(), QOL_DOMAIN_MAX)) {
      bool duplicate = false;
      for (int i = 0; i < numCustom; i++) if (customDom[i] == l) { duplicate = true; break; }
      if (duplicate) continue;
      customDom[numCustom] = l;
      customHash[numCustom] = fnv40(l.c_str(), l.length());
      numCustom++;
    }
  }
  f.close();
  sortCustom();
}
static DomainRuleResult addCustom(String d) {
  d = normalizeRuleDomain(d);
  if (!qolValidDomain(d.c_str(), QOL_DOMAIN_MAX)) return RULE_INVALID;
  if (numCustom >= MAX_CUSTOM) return RULE_FULL;
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) return RULE_DUPLICATE;
  customDom[numCustom] = d;
  customHash[numCustom] = fnv40(d.c_str(), d.length());
  numCustom++;
  sortCustom();
  if (!saveDomainList("/custom.txt", customDom, numCustom)) {
    loadCustom();
    return RULE_SAVE_FAILED;
  }
  return RULE_OK;
}
static DomainRuleResult removeCustom(String d) {
  d = normalizeRuleDomain(d);
  if (!qolValidDomain(d.c_str(), QOL_DOMAIN_MAX)) return RULE_INVALID;
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) {
    for (int j = i; j < numCustom - 1; j++) { customDom[j] = customDom[j+1]; customHash[j] = customHash[j+1]; }
    numCustom--;
    if (!saveDomainList("/custom.txt", customDom, numCustom)) {
      loadCustom();
      return RULE_SAVE_FAILED;
    }
    return RULE_OK;
  }
  return RULE_NOT_FOUND;
}

// ---- allowed domains (whitelist - overrides blocklist + custom blocks) ----
// Same sorted-hash structure as customDom. An entry matches the queried
// domain or any parent suffix, so "example.com" allows "ads.example.com".
String allowDom[MAX_CUSTOM];
uint64_t allowHash[MAX_CUSTOM];
int numAllow = 0;

static void sortAllow() {
  for (int i = 1; i < numAllow; i++) {
    uint64_t h = allowHash[i]; String d = allowDom[i];
    int j = i - 1;
    while (j >= 0 && allowHash[j] > h) { allowHash[j+1] = allowHash[j]; allowDom[j+1] = allowDom[j]; j--; }
    allowHash[j+1] = h; allowDom[j+1] = d;
  }
}
static bool inAllowHash(const char* domain, size_t len) {
  return qolSortedHashDomainContains(allowHash, (size_t)numAllow, fnv40(domain, len),
      domain, len, [](size_t i) { return allowDom[i].c_str(); });
}
// Walk the domain and its parent suffixes like isBlocked(), but consult the
// allowlist. Stops before the bare TLD for the same reason.
static bool inAllowlist(const char* domain, size_t dlen) {
  return qolDomainSuffixWalk(domain, dlen, [](const char* suffix, size_t len) {
    return inAllowHash(suffix, len);
  });
}
static void loadAllow() {
  numAllow = 0;
  File f = LittleFS.open("/allow.txt", "r");
  if (!f) return;
  while (f.available() && numAllow < MAX_CUSTOM) {
    String l = normalizeRuleDomain(f.readStringUntil('\n'));
    if (qolValidDomain(l.c_str(), QOL_DOMAIN_MAX)) {
      bool duplicate = false;
      for (int i = 0; i < numAllow; i++) if (allowDom[i] == l) { duplicate = true; break; }
      if (duplicate) continue;
      allowDom[numAllow] = l;
      allowHash[numAllow] = fnv40(l.c_str(), l.length());
      numAllow++;
    }
  }
  f.close();
  sortAllow();
}
static DomainRuleResult addAllow(String d) {
  d = normalizeRuleDomain(d);
  if (!qolValidDomain(d.c_str(), QOL_DOMAIN_MAX)) return RULE_INVALID;
  if (numAllow >= MAX_CUSTOM) return RULE_FULL;
  for (int i = 0; i < numAllow; i++) if (allowDom[i] == d) return RULE_DUPLICATE;
  allowDom[numAllow] = d;
  allowHash[numAllow] = fnv40(d.c_str(), d.length());
  numAllow++;
  sortAllow();
  if (!saveDomainList("/allow.txt", allowDom, numAllow)) {
    loadAllow();
    return RULE_SAVE_FAILED;
  }
  return RULE_OK;
}
static DomainRuleResult removeAllow(String d) {
  d = normalizeRuleDomain(d);
  if (!qolValidDomain(d.c_str(), QOL_DOMAIN_MAX)) return RULE_INVALID;
  for (int i = 0; i < numAllow; i++) if (allowDom[i] == d) {
    for (int j = i; j < numAllow - 1; j++) { allowDom[j] = allowDom[j+1]; allowHash[j] = allowHash[j+1]; }
    numAllow--;
    if (!saveDomainList("/allow.txt", allowDom, numAllow)) {
      loadAllow();
      return RULE_SAVE_FAILED;
    }
    return RULE_OK;
  }
  return RULE_NOT_FOUND;
}

// ---- banned IPs (decoupled from client table) ----
uint32_t bannedIP[MAX_BAN]; int numBanned = 0;
static bool isBannedIP(uint32_t ip) { for (int i = 0; i < numBanned; i++) if (bannedIP[i] == ip) return true; return false; }
static bool addBannedIP(uint32_t ip) {
  if (isBannedIP(ip)) return false;
  if (numBanned >= MAX_BAN) return false;
  bannedIP[numBanned++] = ip;
  return true;
}
static bool removeBannedIP(uint32_t ip) {
  for (int i = 0; i < numBanned; i++) if (bannedIP[i] == ip) {
    for (int j = i; j < numBanned - 1; j++) bannedIP[j] = bannedIP[j+1];
    numBanned--;
    return true;
  }
  return false;
}
static void loadBanned() {
  numBanned = 0;
  File f = LittleFS.open("/banned.txt", "r");
  if (!f) return;
  while (f.available() && numBanned < MAX_BAN) {
    String l = f.readStringUntil('\n'); l.trim();
    IPAddress ip;
    if (l.length() && ip.fromString(l)) bannedIP[numBanned++] = (uint32_t)ip;
  }
  f.close();
}
static void saveBanned() {
  File f = LittleFS.open("/banned.txt", "w");
  if (!f) return;
  for (int i = 0; i < numBanned; i++) { IPAddress ip(bannedIP[i]); f.println(ip.toString()); }
  f.close();
}

// ---- client table (with LRU eviction) ----
struct Dev { uint32_t ip; uint8_t mac[6]; uint32_t blocked, allowed, lastSeen; bool banned; };
// Retained per-client stats - PSRAM like the query log/stats tables.
static Dev* clients = nullptr;
int numClients = 0;
uint32_t totalBlocked = 0, totalAllowed = 0;
uint32_t totalRewritten = 0;

static void getMac(uint32_t ip, uint8_t* mac) {
  memset(mac, 0, 6);
  ip4_addr_t ipa; ipa.addr = ip;
  struct eth_addr* eth = nullptr; const ip4_addr_t* ipret = nullptr;
  for (struct netif* nif = netif_list; nif; nif = nif->next)
    if (etharp_find_addr(nif, &ipa, &eth, &ipret) >= 0 && eth) { memcpy(mac, eth->addr, 6); return; }
}
static Dev* getClient(uint32_t ip) {
  if (!clients) return nullptr;
  for (int i = 0; i < numClients; i++)
    if (clients[i].ip == ip) { clients[i].lastSeen = millis(); return &clients[i]; }
  int slot = numClients;
  if (numClients >= MAX_CLIENTS) {
    // Evict stalest client
    int oldest = 0;
    for (int i = 1; i < numClients; i++)
      if (clients[i].lastSeen < clients[oldest].lastSeen) oldest = i;
    slot = oldest;
  } else {
    numClients++;
  }
  Dev* c = &clients[slot];
  c->ip = ip; c->blocked = c->allowed = 0; c->lastSeen = millis();
  c->banned = isBannedIP(ip);
  getMac(ip, c->mac);
  return c;
}

// ---- persistent DNS rewrites ----
static const int MAX_REWRITES = 64;
enum RewriteKind : uint8_t { RW_A, RW_AAAA, RW_ALIAS };
struct RewriteEntry {
  char domain[254];       // wildcard suffix without "*."
  char target[254];       // canonical IP text or alias name
  uint8_t address[16];
  uint8_t domainLen;
  uint8_t targetLen;
  RewriteKind kind;
  bool wildcard;
  bool pending;           // loaded from flash before wall clock sync
  int64_t expiresUnix;
  uint32_t expiresMs;
};
static RewriteEntry rewrites[MAX_REWRITES];
static int numRewrites = 0;
static uint32_t rewriteMaintenanceMs = 0;

static bool rewriteLocalName(const char* name, size_t len) {
  auto zone = [&](const char* suffix) {
    size_t n = strlen(suffix);
    return len >= n && memcmp(name + len - n, suffix, n) == 0 &&
           (len == n || name[len - n - 1] == '.');
  };
  return zone("localhost") || zone("local") || zone("in-addr.arpa") ||
         zone("ip6.arpa") || (len == strlen("use-application-dns.net") &&
         memcmp(name, "use-application-dns.net", len) == 0) ||
         (len == strlen("mask.icloud.com") && memcmp(name, "mask.icloud.com", len) == 0) ||
         (len == strlen("mask-h2.icloud.com") && memcmp(name, "mask-h2.icloud.com", len) == 0);
}
static bool rewriteNameValid(const char* in, char* out, size_t cap, bool allowWildcard,
                             bool& wildcard, uint8_t& outLen) {
  if (!in) return false;
  String s(in); s.trim(); s.toLowerCase();
  wildcard = false;
  if (allowWildcard && s.startsWith("*.")) { wildcard = true; s.remove(0, 2); }
  if (s.endsWith(".")) s.remove(s.length() - 1);
  if (!s.length() || s.length() > 253 || s.length() + 1 > cap) return false;
  size_t label = 0; bool allDigits = true; int dots = 0;
  for (size_t i = 0; i <= s.length(); i++) {
    if (i == s.length() || s[i] == '.') {
      if (!label || label > 63) return false;
      if (i < s.length()) { dots++; label = 0; allDigits = true; continue; }
      break;
    }
    char c = s[i];
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
    if (c == '-' && (label == 0 || i + 1 == s.length() || s[i + 1] == '.')) return false;
    if (c < '0' || c > '9') allDigits = false;
    label++;
  }
  if (allDigits || (wildcard && dots == 0) || rewriteLocalName(s.c_str(), s.length())) return false;
  memcpy(out, s.c_str(), s.length() + 1); outLen = (uint8_t)s.length();
  return true;
}
static bool rewriteParseIpv6(const char* s, size_t len, uint8_t out[16]) {
  uint16_t groups[8] = {0}; int n = 0, gap = -1; size_t i = 0;
  if (len < 2) return false;
  if (s[0] == ':') { if (s[1] != ':') return false; gap = 0; i = 2; if (i == len) { memset(out, 0, 16); return true; } }
  while (i < len) {
    if (n >= 8) return false;
    size_t end = i; while (end < len && s[end] != ':') end++;
    bool dotted = false;
    for (size_t k = i; k < end; k++) if (s[k] == '.') dotted = true;
    if (dotted) {
      uint32_t v4;
      if (end != len || n > 6 || !qolParseIpv4(String(s).substring(i, end).c_str(), &v4)) return false;
      groups[n++] = (uint16_t)(v4 >> 16);
      groups[n++] = (uint16_t)v4;
      break;
    }
    if (end == i || end - i > 4) return false;
    unsigned v = 0;
    for (size_t k = i; k < end; k++) {
      char c = s[k]; unsigned h = c >= '0' && c <= '9' ? c - '0' :
        c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : 16;
      if (h > 15) return false; v = (v << 4) | h;
    }
    groups[n++] = (uint16_t)v; i = end;
    if (i == len) break;
    i++; if (i == len) return false;
    if (s[i] == ':') { if (gap >= 0) return false; gap = n; i++; if (i == len) break; }
  }
  if (gap < 0 && n != 8) return false;
  if (gap >= 0 && n >= 8) return false;
  uint16_t full[8] = {0};
  if (gap < 0) memcpy(full, groups, sizeof(full));
  else {
    int tail = n - gap;
    for (int k = 0; k < gap; k++) full[k] = groups[k];
    for (int k = 0; k < tail; k++) full[8 - tail + k] = groups[gap + k];
  }
  for (int k = 0; k < 8; k++) { out[2*k] = full[k] >> 8; out[2*k+1] = full[k] & 255; }
  return true;
}
static bool rewriteParseTarget(const char* in, RewriteKind& kind, char* out, uint8_t addr[16],
                               uint8_t& outLen) {
  if (!in) return false;
  String s(in); s.trim(); s.toLowerCase();
  uint32_t ipv4;
  if (qolParseIpv4(s.c_str(), &ipv4)) {
    kind = RW_A; IPAddress ip = qolIpv4ToIpAddr(ipv4);
    String canon = ip.toString(); if (canon.length() + 1 > 254) return false;
    strcpy(out, canon.c_str()); outLen = (uint8_t)canon.length();
    for (int i = 0; i < 4; i++) addr[i] = ip[i];
    return true;
  }
  if (rewriteParseIpv6(s.c_str(), s.length(), addr)) {
    kind = RW_AAAA;
    if (s.length() + 1 > 254) return false;
    strcpy(out, s.c_str()); outLen = (uint8_t)s.length();
    return true;
  }
  bool wildcard = false; uint8_t n = 0; char name[254];
  if (!rewriteNameValid(s.c_str(), name, sizeof(name), false, wildcard, n)) return false;
  kind = RW_ALIAS; strcpy(out, name); outLen = n;
  memset(addr, 0, 16);
  return true;
}
static bool rewriteKeyEqual(const RewriteEntry& e, const char* domain, bool wildcard) {
  return e.wildcard == wildcard && strcmp(e.domain, domain) == 0;
}
static bool rewriteEntryActive(const RewriteEntry& e, uint32_t now) {
  return !e.pending && (e.expiresUnix == 0 || (int32_t)(now - e.expiresMs) < 0);
}
static bool rewriteDomainMatches(const RewriteEntry& e, const char* qname) {
  if (!e.wildcard) return strcmp(e.domain, qname) == 0;
  size_t q = strlen(qname), d = e.domainLen;
  return q > d && qname[q - d - 1] == '.' && memcmp(qname + q - d, e.domain, d) == 0;
}
static int rewriteFind(const char* qname, uint32_t now, bool includePending = false) {
  int best = -1; size_t bestLen = 0;
  for (int i = 0; i < numRewrites; i++) {
    const RewriteEntry& e = rewrites[i];
    if (includePending ? e.pending : !rewriteEntryActive(e, now)) continue;
    if (!rewriteDomainMatches(e, qname)) continue;
    if (!e.wildcard) return i;
    if (e.domainLen > bestLen) { best = i; bestLen = e.domainLen; }
  }
  return best;
}
static uint32_t rewriteSecondsLeft(const RewriteEntry& e, uint32_t now) {
  if (e.expiresUnix == 0) return 86400;  // indefinite: TTL path caps at 30 s anyway
  if (!rewriteEntryActive(e, now)) return 0;
  return (uint32_t)(e.expiresMs - now + 999) / 1000;
}
static bool rewriteAliasWouldLoop(const char* domain, bool wildcard, const char* target, uint32_t now) {
  char current[254]; strlcpy(current, target, sizeof(current));
  char seen[9][254] = {{0}};
  RewriteEntry original = {};
  strlcpy(original.domain, domain, sizeof(original.domain));
  original.domainLen = (uint8_t)strlen(domain);
  original.wildcard = wildcard;
  for (int hop = 0; hop < 9; hop++) {
    if (rewriteDomainMatches(original, current)) return true;
    for (int i = 0; i < hop; i++) if (strcmp(seen[i], current) == 0) return true;
    strlcpy(seen[hop], current, sizeof(seen[hop]));
    int idx = rewriteFind(current, now);
    if (idx < 0) return false;
    int alias = -1;
    for (int i = 0; i < numRewrites; i++)
      if (rewriteEntryActive(rewrites[i], now) && rewriteKeyEqual(rewrites[i], rewrites[idx].domain, rewrites[idx].wildcard) &&
          rewrites[i].kind == RW_ALIAS) { alias = i; break; }
    if (alias < 0) return false;
    strlcpy(current, rewrites[alias].target, sizeof(current));
  }
  return true;
}
static int rewriteFindKind(const RewriteEntry& match, RewriteKind kind, uint32_t now) {
  for (int i = 0; i < numRewrites; i++)
    if (rewriteEntryActive(rewrites[i], now) &&
        rewriteKeyEqual(rewrites[i], match.domain, match.wildcard) &&
        rewrites[i].kind == kind) return i;
  return -1;
}
static bool rewriteSave() {
  File f = LittleFS.open("/rewrites.cfg.tmp", "w");
  if (!f) return false;
  for (int i = 0; i < numRewrites; i++) {
    const RewriteEntry& e = rewrites[i];
    if (e.expiresUnix && !e.pending && (int32_t)(millis() - e.expiresMs) >= 0) continue;
    if (e.expiresUnix && e.expiresUnix <= (int64_t)time(nullptr) && !e.pending) continue;
    if (e.wildcard) f.print("*.");
    f.print(e.domain); f.print('\t'); f.print(e.target); f.print('\t'); f.println((long long)e.expiresUnix);
  }
  bool ok = !f.getWriteError(); f.close();
  if (!ok || !LittleFS.rename("/rewrites.cfg.tmp", "/rewrites.cfg")) {
    LittleFS.remove("/rewrites.cfg.tmp"); return false;
  }
  return true;
}
static void rewriteLoad() {
  numRewrites = 0;
  File f = LittleFS.open("/rewrites.cfg", "r"); if (!f) return;
  while (f.available() && numRewrites < MAX_REWRITES) {
    String line = f.readStringUntil('\n'); line.trim(); if (!line.length()) continue;
    int a = line.indexOf('\t'), b = line.indexOf('\t', a + 1);
    if (a <= 0 || b <= a + 1) continue;
    String rawDomain = line.substring(0, a), rawTarget = line.substring(a + 1, b);
    String rawExpiry = line.substring(b + 1); rawExpiry.trim();
    if (!rawExpiry.length()) continue;
    errno = 0;
    char* end = nullptr;
    long long parsedExpiry = strtoll(rawExpiry.c_str(), &end, 10);
    if (errno == ERANGE || end == rawExpiry.c_str() || *end != 0 || parsedExpiry < 0) continue;
    int64_t expiry = (int64_t)parsedExpiry;
    RewriteEntry e = {};
    if (!rewriteNameValid(rawDomain.c_str(), e.domain, sizeof(e.domain), true, e.wildcard, e.domainLen) ||
        !rewriteParseTarget(rawTarget.c_str(), e.kind, e.target, e.address, e.targetLen)) continue;
    e.expiresUnix = expiry; e.pending = true;
    bool duplicate = false, conflict = false;
    for (int i = 0; i < numRewrites; i++) {
      if (!rewriteKeyEqual(rewrites[i], e.domain, e.wildcard)) continue;
      if (rewrites[i].kind == e.kind) duplicate = true;
      if ((rewrites[i].kind == RW_ALIAS) != (e.kind == RW_ALIAS)) conflict = true;
    }
    if (!duplicate && !conflict) rewrites[numRewrites++] = e;
  }
  f.close();
}
// Set while a remote blocklist fetch owns /blocklist.new* on the blfetch
// task (declared here because rewriteMaintain/checkToken/stats all gate on
// it). littlefs is NOT thread-safe: while this is set, loopTask must do zero
// LittleFS work or the concurrent writers corrupt the filesystem.
static volatile bool blUpdateBusy = false;
static void rewriteMaintain() {
  if (blUpdateBusy) return;  // rewriteSave() writes LittleFS - task owns it now
  uint32_t now = millis();
  if ((uint32_t)(now - rewriteMaintenanceMs) < 1000) return;
  rewriteMaintenanceMs = now;
  bool changed = false;
  const int64_t unixNow = (int64_t)time(nullptr);
  for (int i = 0; i < numRewrites;) {
    RewriteEntry& e = rewrites[i];
    if (e.pending && e.expiresUnix == 0) { e.pending = false; i++; continue; }
    if (e.pending && unixNow > 1600000000) {
      int64_t left = e.expiresUnix - unixNow;
      if (left <= 0 || left > 86460) { changed = true; }
      else { e.pending = false; e.expiresMs = now + (uint32_t)left * 1000; i++; continue; }
    } else if (e.expiresUnix && !e.pending && (int32_t)(now - e.expiresMs) >= 0) {
      changed = true;
    } else { i++; continue; }
    for (int j = i; j < numRewrites - 1; j++) rewrites[j] = rewrites[j + 1];
    numRewrites--;
  }
  if (changed) rewriteSave();
}
static bool rewriteAdd(const char* rawDomain, const char* rawTarget, uint32_t minutes, String& message) {
  if (minutes > 1440) { message = "duration must be 0 (indefinite) or 1..1440 minutes"; return false; }
  int64_t unixNow = (int64_t)time(nullptr);
  if (minutes && unixNow <= 1600000000) { message = "device clock is not synced; rewrites need valid time"; return false; }
  RewriteEntry e = {};
  if (!rewriteNameValid(rawDomain, e.domain, sizeof(e.domain), true, e.wildcard, e.domainLen)) {
    message = "invalid domain or name is reserved for local DNS"; return false;
  }
  if (!rewriteParseTarget(rawTarget, e.kind, e.target, e.address, e.targetLen)) {
    message = "answer must be a valid IPv4 address, IPv6 address, or domain name"; return false;
  }
  uint32_t now = millis();
  int replace = -1;
  for (int i = 0; i < numRewrites; i++) {
    if (!rewriteKeyEqual(rewrites[i], e.domain, e.wildcard)) continue;
    if ((e.kind == RW_ALIAS) != (rewrites[i].kind == RW_ALIAS)) {
      message = "a name cannot have both an alias and address rewrites"; return false;
    }
    if (rewrites[i].kind == e.kind) replace = i;
  }
  if (e.kind == RW_ALIAS) {
    if (strcmp(e.domain, e.target) == 0) { message = "a domain cannot alias itself"; return false; }
    if (rewriteAliasWouldLoop(e.domain, e.wildcard, e.target, now)) {
      message = "that alias would create a loop"; return false;
    }
  }
  if (replace < 0 && numRewrites >= MAX_REWRITES) { message = "rewrite list full (64)"; return false; }
  e.pending = false;
  e.expiresUnix = minutes ? unixNow + (int64_t)minutes * 60 : 0;
  e.expiresMs = minutes ? now + minutes * 60000UL : 0;
  RewriteEntry previous;
  if (replace >= 0) { previous = rewrites[replace]; rewrites[replace] = e; }
  else rewrites[numRewrites++] = e;
  if (!rewriteSave()) {
    if (replace >= 0) rewrites[replace] = previous; else numRewrites--;
    message = "could not save rewrite to flash"; return false;
  }
  message = replace >= 0 ? "rewrite updated" : "rewrite added";
  return true;
}
static bool rewriteRemove(const char* rawDomain, const char* rawTarget, String& message) {
  RewriteEntry key = {};
  if (!rewriteNameValid(rawDomain, key.domain, sizeof(key.domain), true, key.wildcard, key.domainLen)) {
    message = "invalid rewrite domain"; return false;
  }
  RewriteKind kind; char target[254]; uint8_t addr[16], targetLen;
  if (!rewriteParseTarget(rawTarget, kind, target, addr, targetLen)) {
    message = "invalid rewrite target"; return false;
  }
  for (int i = 0; i < numRewrites; i++) {
    if (rewriteKeyEqual(rewrites[i], key.domain, key.wildcard) && rewrites[i].kind == kind &&
        strcmp(rewrites[i].target, target) == 0) {
      RewriteEntry removed = rewrites[i];
      for (int j = i; j < numRewrites - 1; j++) rewrites[j] = rewrites[j + 1];
      numRewrites--;
      if (!rewriteSave()) {
        for (int j = numRewrites; j > i; j--) rewrites[j] = rewrites[j - 1];
        rewrites[i] = removed; numRewrites++;
        message = "could not save rewrite removal to flash"; return false;
      }
      message = "rewrite removed"; return true;
    }
  }
  message = "no such rewrite"; return false;
}

// ---- DNS parsing (robust bounds checking) ----
static size_t parseQuery(const uint8_t* pkt, int len, char* out, uint16_t* qtype, int* qend) {
  if (len < 13) return 0;
  int i = 12; size_t o = 0;
  while (i < len) {
    uint8_t l = pkt[i++];
    if (l == 0) break;
    if (l & 0xC0) return 0;  // compression pointer - invalid in a query
    if (o + l + 1 >= 250 || i + l > len) return 0;
    if (o) out[o++] = '.';
    for (uint8_t k = 0; k < l; k++) out[o++] = tolower(pkt[i++]);
  }
  out[o] = 0;
  if (i + 4 > len) return 0;  // need qtype(2) + qclass(2)
  *qtype = (pkt[i] << 8) | pkt[i + 1];
  *qend = i + 4;
  // strip leading www.
  if (o > 4 && strncmp(out, "www.", 4) == 0) { memmove(out, out + 4, o - 3); o -= 4; }
  return o;
}

// ---- DNS blocking (A -> 0.0.0.0, AAAA -> ::) ----
static int buildBlocked(uint8_t* pkt, int qend, uint16_t qtype) {
  // flags: response, recursion available; ANCOUNT=1 for A/AAAA, 0 otherwise
  pkt[2] = 0x81; pkt[3] = 0x80;
  pkt[6] = 0; pkt[7] = (qtype == 1 || qtype == 28) ? 1 : 0;
  pkt[8] = 0; pkt[9] = 0; pkt[10] = 0; pkt[11] = 0;  // NSCOUNT=ARCOUNT=0 (no EDNS in reply)
  if (qtype == 1) {
    // A record: 0.0.0.0, TTL 300
    const uint8_t ans[] = {0xC0,0x0C, 0,1, 0,1, 0,0,1,0x2C, 0,4, 0,0,0,0};
    memcpy(pkt + qend, ans, sizeof(ans));
    return qend + sizeof(ans);
  }
  if (qtype == 28) {
    // AAAA record: ::, TTL 300
    const uint8_t ans[] = {0xC0,0x0C, 0,28, 0,1, 0,0,1,0x2C, 0,16, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
    memcpy(pkt + qend, ans, sizeof(ans));
    return qend + sizeof(ans);
  }
  return qend;  // other qtypes: no answer (NXDOMAIN-ish)
}

// SERVFAIL: upstream unreachable / server too busy. Tells the client to
// fail fast and retry (or try its next resolver) instead of waiting out
// the full timeout in silence.
static int buildServFail(uint8_t* pkt, int qend) {
  pkt[2] = 0x81; pkt[3] = 0x82;  // QR+RD, RA + RCODE=2 (SERVFAIL)
  pkt[6] = pkt[7] = pkt[8] = pkt[9] = pkt[10] = pkt[11] = 0;
  return qend;
}

static int buildRewriteAnswer(uint8_t* pkt, int qend, uint16_t qtype, const char* qname,
                              uint32_t now) {
  int match = rewriteFind(qname, now);
  if (match < 0) return 0;
  const RewriteEntry& selected = rewrites[match];
  int alias = rewriteFindKind(selected, RW_ALIAS, now);
  if (alias < 0 && qtype != 1 && qtype != 28) return 0;
  int address = qtype == 1 ? rewriteFindKind(selected, RW_A, now) :
                qtype == 28 ? rewriteFindKind(selected, RW_AAAA, now) : -1;
  const RewriteEntry* answer = alias >= 0 ? &rewrites[alias] :
                               address >= 0 ? &rewrites[address] : nullptr;
  int rlen = qend;
  pkt[2] = (uint8_t)(0x80 | (pkt[2] & 0x01));
  pkt[3] = (uint8_t)(0x80 | (pkt[3] & 0x10));
  pkt[6] = 0; pkt[7] = 0;
  pkt[8] = pkt[9] = pkt[10] = pkt[11] = 0;
  size_t maxAnswer = answer && answer->kind == RW_AAAA ? 28 : answer ? 16 : 0;
  if (answer && answer->kind == RW_ALIAS) {
    size_t labels = 1;
    for (size_t i = 0; i < answer->targetLen; i++) if (answer->target[i] == '.') labels++;
    maxAnswer = 13 + (size_t)answer->targetLen + labels;
  }
  if ((size_t)qend + maxAnswer > DNS_BUF_SIZE) {
    pkt[2] |= 0x02; // TC: the client can retry over TCP
    return rlen;
  }
  pkt[7] = answer ? 1 : 0;
  if (!answer) return rlen;
  uint32_t ttl = rewriteSecondsLeft(*answer, now);
  if (ttl > 30) ttl = 30;
  if (!ttl) { pkt[7] = 0; return rlen; }
  pkt[rlen++] = 0xC0; pkt[rlen++] = 0x0C; // owner = queried name
  uint16_t rrType = answer->kind == RW_ALIAS ? 5 : answer->kind == RW_A ? 1 : 28;
  pkt[rlen++] = (uint8_t)(rrType >> 8); pkt[rlen++] = (uint8_t)rrType;
  pkt[rlen++] = 0; pkt[rlen++] = 1; // IN
  pkt[rlen++] = (uint8_t)(ttl >> 24); pkt[rlen++] = (uint8_t)(ttl >> 16);
  pkt[rlen++] = (uint8_t)(ttl >> 8); pkt[rlen++] = (uint8_t)ttl;
  int rdlenAt = rlen; rlen += 2;
  if (answer->kind == RW_A) {
    pkt[rdlenAt] = 0; pkt[rdlenAt + 1] = 4;
    memcpy(pkt + rlen, answer->address, 4); rlen += 4;
  } else if (answer->kind == RW_AAAA) {
    pkt[rdlenAt] = 0; pkt[rdlenAt + 1] = 16;
    memcpy(pkt + rlen, answer->address, 16); rlen += 16;
  } else {
    size_t pos = 0; uint16_t rdlen = 0;
    while (pos < answer->targetLen) {
      size_t end = pos;
      while (end < answer->targetLen && answer->target[end] != '.') end++;
      size_t labelLen = end - pos;
      if (!labelLen || labelLen > 63 || rlen + labelLen + 2 >= DNS_BUF_SIZE) return 0;
      pkt[rlen++] = (uint8_t)labelLen;
      memcpy(pkt + rlen, answer->target + pos, labelLen); rlen += labelLen;
      rdlen += (uint16_t)(labelLen + 1);
      pos = end + 1;
    }
    pkt[rlen++] = 0; rdlen++;
    pkt[rdlenAt] = (uint8_t)(rdlen >> 8); pkt[rdlenAt + 1] = (uint8_t)rdlen;
  }
  return rlen;
}

// ---- async DNS forwarding ----
WiFiUDP dnsServer;     // listens on :53 for client queries
WiFiUDP upstream;      // ephemeral port for upstream queries/replies
WiFiUDP tcpUpstream;   // separate socket for TCP DNS forwarding

// ---- DNS query log (fixed-size RAM ring buffer) ----
// Capacity is compile-time configurable: -DDNS_LOG_CAP=128 etc.
// Entries are never written to flash; the oldest is overwritten on wrap.
// Recording is a few memcpy's into a static array - it cannot block or
// crash DNS processing (no allocation, no I/O).
#ifndef DNS_LOG_CAP
#define DNS_LOG_CAP 256   // ~20 KB PSRAM; persisted to flash (see /qd.dat)
#endif
#define DNS_LOG_DOM 64   // stored domain chars (truncated)
enum : uint8_t { DL_ALLOWED = 0, DL_BLOCKED = 1, DL_FAILED = 2, DL_REWRITTEN = 3 };
struct DnsLogEnt {
  uint32_t ms;       // millis() timestamp
  uint32_t ts;       // epoch seconds (SNTP-synced; ~0 until first sync)
  uint32_t ip;       // client IP, same uint32 form as the client table
  uint16_t domLen;
  uint16_t qtype;    // DNS query type (1=A, 28=AAAA, ...)
  uint8_t result;    // DL_*
  uint8_t reason;    // 0 none, 1 custom, 2 blocklist, 3 banned, 4 dropped, 5 no-reply, 6 rewrite
  char dom[DNS_LOG_DOM];
};
// Buffer lives in PSRAM (8 MB on N16R8) - allocated once at boot. Internal
// SRAM stays free for the DNS hot path; the log is cold data.
static DnsLogEnt* dnsLogBuf = nullptr;
static uint16_t dnsLogHead = 0;    // next write slot
static uint16_t dnsLogCount = 0;   // valid entries (<= DNS_LOG_CAP)
static bool dnsLogCollect = true;  // pause/resume collection

// ---- Domain query stats (fixed-size hash table in PSRAM) ----
// One table counting every client query split by outcome: a=allowed,
// b=blocked, f=failed. Rows are keyed by (domain, client IP) so the
// dashboard can show who asked for what. Counts are applied once per
// query at the point its result is known (blocked reply, upstream relay,
// timeout, pending-full drop) - never per packet, so retries cannot
// double-count. No per-request storage; on a full probe window the
// lowest-total slot is evicted.
// Capacity is compile-time configurable: -DQUERYSTAT_CAP=N.
#ifndef QUERYSTAT_CAP
#define QUERYSTAT_CAP 512  // ~45 KB PSRAM; persisted to flash (see /qd.dat)
#endif
#define STAT_PROBE 8    // linear-probe window per lookup
struct BlockStatEnt {
  uint32_t a, b, f, w;            // allowed / blocked / failed / rewritten counts
  uint32_t ip;                    // client IP (same uint32 form as client table)
  uint32_t lastMs;                // millis() of last hit
  uint16_t qtype;                 // DNS query type (A=1, AAAA=28, ...)
  char dom[DNS_LOG_DOM];
};
static BlockStatEnt* queryStatBuf = nullptr;
// Dirty flag for the flash snapshot (qdFlush/qdLoad are defined below).
static bool qdDirty = false;
static uint32_t qdFlushMs = 0;

static uint32_t statHash(const char* s, size_t n) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < n; i++) {
    char c = s[i];
    if (c >= 'A' && c <= 'Z') c += 32;   // DNS names are case-insensitive
    h = (h ^ (uint8_t)c) * 16777619u;
  }
  return h;
}
// Full domain string + client IP are stored and compared - hash collisions
// can never merge two different (domain, client) pairs; a collision only
// costs an extra probe slot. result is DL_ALLOWED / DL_BLOCKED / DL_FAILED.
static void statOutcome(const char* dom, size_t dlen, uint32_t ip, uint16_t qtype, uint8_t result) {
  if (!queryStatBuf || !dom || !dlen) return;
  size_t n = dlen < (DNS_LOG_DOM - 1) ? dlen : (DNS_LOG_DOM - 1);
  uint32_t h = statHash(dom, n) ^ (ip * 2654435761u) ^ ((uint32_t)qtype * 2246822519u);
  int firstEmpty = -1, victim = -1;
  uint32_t victimTotal = 0xFFFFFFFFu;
  int slot = -1;
  for (int p = 0; p < STAT_PROBE; p++) {
    int idx = (int)((h + p) % QUERYSTAT_CAP);
    BlockStatEnt& e = queryStatBuf[idx];
    if (!e.dom[0]) { if (firstEmpty < 0) firstEmpty = idx; continue; }
    if (e.ip == ip && e.qtype == qtype && strlen(e.dom) == n && strncasecmp(e.dom, dom, n) == 0) {
      slot = idx; break;
    }
    uint32_t t = e.a + e.b + e.f + e.w;
    if (t < victimTotal) { victimTotal = t; victim = idx; }
  }
  if (slot < 0) {
    slot = firstEmpty >= 0 ? firstEmpty : victim;
    if (slot < 0) return;   // unreachable: probe window always yields a slot
    BlockStatEnt& e = queryStatBuf[slot];
    memset(&e, 0, sizeof(e));
    memcpy(e.dom, dom, n);
    e.dom[n] = 0;
    e.ip = ip;
    e.qtype = qtype;
  }
  BlockStatEnt& e = queryStatBuf[slot];
  if (result == DL_BLOCKED) e.b++;
  else if (result == DL_REWRITTEN) e.w++;
  else if (result == DL_FAILED) e.f++;
  else e.a++;
  e.lastMs = millis();
  qdDirty = true;
}

// ---- Query retry dedup (UDP retransmissions) ----
// A client that doesn't get a reply resends the identical query from the
// same socket (same ip+port, ID, qtype, qname) after ~1 s. Returns true
// for a new request (and records it); false for a retry inside the window.
// Callers carry the result into statOutcome only when this returns true.
#define DEDUP_CAP 64
#define DEDUP_WINDOW_MS 2500
struct DedupEnt { uint32_t ip, domHash, ms; uint16_t id, qtype, port; };
static DedupEnt dedupBuf[DEDUP_CAP];
static uint8_t dedupHead = 0;
static bool queryStatDedup(uint32_t ip, uint16_t port, uint16_t id, uint16_t qtype,
                           const char* dom, size_t dl) {
  if (!queryStatBuf || !dom || !dl) return false;
  size_t n = dl < (DNS_LOG_DOM - 1) ? dl : (DNS_LOG_DOM - 1);
  uint32_t h = statHash(dom, n);
  uint32_t now = millis();
  for (int i = 0; i < DEDUP_CAP; i++) {
    DedupEnt& d = dedupBuf[i];
    // The full tuple must match - a retransmission reuses the same
    // socket, ID, qtype and qname. Anything else is a new request.
    if (d.ip == ip && d.port == port && d.id == id && d.qtype == qtype &&
        d.domHash == h && now - d.ms < DEDUP_WINDOW_MS) {
      return false;   // retry of an in-flight/recent identical query
    }
  }
  DedupEnt& d = dedupBuf[dedupHead];
  d.ip = ip; d.port = port; d.id = id; d.qtype = qtype; d.domHash = h; d.ms = now;
  dedupHead = (uint8_t)((dedupHead + 1) % DEDUP_CAP);
  return true;
}

static void dnsLogAdd(uint32_t ip, const char* dom, size_t dlen, uint16_t qtype, uint8_t result, uint8_t reason) {
  if (!dnsLogCollect || !dnsLogBuf) return;
  DnsLogEnt& e = dnsLogBuf[dnsLogHead];
  e.ms = millis();
  e.ts = (uint32_t)time(nullptr);  // ~boot-uptime until SNTP syncs
  e.ip = ip;
  e.qtype = qtype;
  e.result = result;
  e.reason = reason;
  size_t n = dlen < (DNS_LOG_DOM - 1) ? dlen : (DNS_LOG_DOM - 1);
  if (n && dom) memcpy(e.dom, dom, n);
  e.dom[n] = 0;
  e.domLen = (uint16_t)n;
  dnsLogHead = (uint16_t)((dnsLogHead + 1) % DNS_LOG_CAP);
  if (dnsLogCount < DNS_LOG_CAP) dnsLogCount++;
  qdDirty = true;
}

// ---- flash persistence for the query log + domain stats ----
// Both RAM buffers are dumped verbatim to /qd.dat (~65 KB, far under the
// 1 MB budget) via a .tmp file + rename so a power cut mid-write cannot
// corrupt the previous snapshot. loop() flushes at most once a minute and
// only when something changed; qdLoad() runs once at boot.
#define QD_FILE "/qd.dat"
#define QD_TMP  "/qd.tmp"
#define QD_FLUSH_MS 60000
#define QD_MAGIC 0x51443400u   // 'QD4\0' - bumped when DnsLogEnt/BlockStatEnt layout changed

static void qdFlush() {
  if (!qdDirty) return;
  File f = LittleFS.open(QD_TMP, "w");
  if (!f) return;
  uint32_t magic = QD_MAGIC;
  uint16_t hdr[4] = { (uint16_t)DNS_LOG_CAP, (uint16_t)QUERYSTAT_CAP,
                      (uint16_t)dnsLogCount, (uint16_t)dnsLogHead };
  f.write((uint8_t*)&magic, sizeof(magic));
  f.write((uint8_t*)hdr, sizeof(hdr));
  if (dnsLogBuf) f.write((uint8_t*)dnsLogBuf, sizeof(DnsLogEnt) * DNS_LOG_CAP);
  if (queryStatBuf) f.write((uint8_t*)queryStatBuf, sizeof(BlockStatEnt) * QUERYSTAT_CAP);
  f.close();
  LittleFS.remove(QD_FILE);
  if (LittleFS.rename(QD_TMP, QD_FILE)) {
    qdDirty = false;
    qdFlushMs = millis();
    LOG("[qd] snapshot saved (%d log + %d stat slots)\n", DNS_LOG_CAP, QUERYSTAT_CAP);
  } else {
    LittleFS.remove(QD_TMP);
    LOGN("[qd] snapshot rename failed - will retry\n");
  }
}
static void qdLoad() {
  File f = LittleFS.open(QD_FILE, "r");
  if (!f) return;
  uint32_t magic = 0;
  uint16_t hdr[4] = {0};
  size_t logBytes = sizeof(DnsLogEnt) * DNS_LOG_CAP;
  size_t statBytes = sizeof(BlockStatEnt) * QUERYSTAT_CAP;
  bool ok = f.read((uint8_t*)&magic, sizeof(magic)) == sizeof(magic) && magic == QD_MAGIC &&
            f.read((uint8_t*)hdr, sizeof(hdr)) == sizeof(hdr) &&
            hdr[0] == DNS_LOG_CAP && hdr[1] == QUERYSTAT_CAP;
  if (!ok) { f.close(); LittleFS.remove(QD_FILE); LOGN("[qd] snapshot corrupt or incompatible - discarded\n"); return; }
  uint16_t lcount = hdr[2], lhead = hdr[3];
  if (lcount > DNS_LOG_CAP) lcount = DNS_LOG_CAP;
  if (lhead >= DNS_LOG_CAP) lhead = 0;
  // Read each section only if its buffer exists; seek past it otherwise so
  // the stats section stays aligned.
  if (dnsLogBuf) {
    ok = f.read((uint8_t*)dnsLogBuf, logBytes) == logBytes;
  } else {
    ok = f.seek(sizeof(magic) + sizeof(hdr) + logBytes);
  }
  if (ok && queryStatBuf) ok = f.read((uint8_t*)queryStatBuf, statBytes) == statBytes;
  f.close();
  if (!ok) { LOGN("[qd] snapshot truncated - discarded\n"); return; }
  dnsLogCount = lcount; dnsLogHead = lhead;
  LOG("[qd] restored %d log entries + stats table\n", dnsLogCount);
}

struct Pending {
  uint32_t clientIP;
  uint16_t clientPort;
  uint16_t originalID;
  uint16_t qtype;           // DNS query type, for the deferred log entry
  uint32_t sentMs;
  uint16_t domLen;          // for deferred DNS-log entry (truncated domain)
  char dom[DNS_LOG_DOM];
  uint8_t raw[DNS_QSTORE];  // original header+question, for SERVFAIL on timeout
  uint16_t rawLen;
  bool statOK;              // count this query in the domain stats (deduped)
  bool active;
};
Pending pending[MAX_PENDING];
int pendingCount = 0;

static int findFreeSlot() {
  for (int i = 0; i < MAX_PENDING; i++) if (!pending[i].active) return i;
  return -1;
}
static void expirePending() {
  uint32_t now = millis();
  for (int i = 0; i < MAX_PENDING; i++)
    if (pending[i].active && (now - pending[i].sentMs) > UPSTREAM_TIMEOUT_MS) {
      // Upstream never answered - log as FAILED (reason 5 = no reply).
      if (pending[i].statOK)
        statOutcome(pending[i].dom, pending[i].domLen, pending[i].clientIP, pending[i].qtype, DL_FAILED);
      dnsLogAdd(pending[i].clientIP, pending[i].dom, pending[i].domLen, pending[i].qtype, DL_FAILED, 5);
      if (pending[i].rawLen) {  // answer SERVFAIL so the client retries fast
        uint8_t rb[DNS_QSTORE];
        memcpy(rb, pending[i].raw, pending[i].rawLen);
        int rl = buildServFail(rb, pending[i].rawLen);
        dnsServer.beginPacket(IPAddress(pending[i].clientIP), pending[i].clientPort);
        dnsServer.write(rb, rl);
        dnsServer.endPacket();
      }
      pending[i].active = false;
      pendingCount--;
    }
}
static bool pollUpstream(uint8_t* buf, int bufSize) {
  int sz = upstream.parsePacket();
  if (sz <= 0) return false;
  // Only accept replies from the configured upstream: a LAN device could
  // otherwise inject answers into the pending table.
  bool fromUp = (upstream.remoteIP() == upstreamDns && upstream.remotePort() == DNS_PORT);
  int rlen = upstream.read(buf, bufSize);
  if (rlen < 2) return true;
  if (!fromUp) return true;  // drained, not relayed
  uint16_t replyID = (buf[0] << 8) | buf[1];
  if (replyID >= MAX_PENDING || !pending[replyID].active) return true;
  // Restore original query ID
  buf[0] = (pending[replyID].originalID >> 8) & 0xFF;
  buf[1] = pending[replyID].originalID & 0xFF;
  dnsServer.beginPacket(pending[replyID].clientIP, pending[replyID].clientPort);
  dnsServer.write(buf, rlen);
  dnsServer.endPacket();
  // Upstream answered and the reply was relayed - ALLOWED.
  if (pending[replyID].statOK)
    statOutcome(pending[replyID].dom, pending[replyID].domLen, pending[replyID].clientIP, pending[replyID].qtype, DL_ALLOWED);
  dnsLogAdd(pending[replyID].clientIP, pending[replyID].dom, pending[replyID].domLen, pending[replyID].qtype, DL_ALLOWED, 0);
  pending[replyID].active = false;
  pendingCount--;
  return true;
}

static uint8_t dnsBuf[DNS_BUF_SIZE];

static bool handleDns() {
  int sz = dnsServer.parsePacket();
  if (sz <= 0) return false;
  lastDnsActivityMs = millis();
  IPAddress cip = dnsServer.remoteIP();
  uint16_t cport = dnsServer.remotePort();
  int qlen = dnsServer.read(dnsBuf, sizeof(dnsBuf));
  if (qlen < 13) return true;

  char domain[256]; uint16_t qtype = 0; int qend = qlen;
  size_t dl = parseQuery(dnsBuf, qlen, domain, &qtype, &qend);

  // Dedup UDP retries of the same (ip, port, id, qtype, qname) - only the
  // first packet's outcome is counted in the domain stats.
  bool statNew = dl && queryStatDedup((uint32_t)cip, cport,
                                      (uint16_t)((dnsBuf[0] << 8) | dnsBuf[1]),
                                      qtype, domain, dl);

  Dev* c = getClient((uint32_t)cip);
  bool ban = c && c->banned;
  // Allowlist wins over both custom blocks and the blocklist; a banned
  // client stays banned regardless.
  bool whitelisted = dl && inAllowlist(domain, dl);
  uint8_t blkWhy = 0;
  // No numHashes guard: custom rules must work even with no blocklist loaded.
  bool blocked = ban || (!whitelisted && blockingOn && dl && isBlocked(domain, dl, &blkWhy));
  int rewriteLen = 0;
  if (!ban && dl && qend >= 4 && dnsBuf[4] == 0 && dnsBuf[5] == 1 &&
      dnsBuf[qend - 2] == 0 && dnsBuf[qend - 1] == 1 &&
      !(dnsBuf[2] & 0xF8) && !(dnsBuf[2] & 0x80))
    rewriteLen = buildRewriteAnswer(dnsBuf, qend, qtype, domain, millis());
  if (rewriteLen > 0) blocked = false;

  if (blocked) {
    if (statNew) statOutcome(domain, dl, (uint32_t)cip, qtype, DL_BLOCKED);
    // reason: 3 banned client, else 1 custom / 2 blocklist
    dnsLogAdd((uint32_t)cip, dl ? domain : "", dl, qtype, DL_BLOCKED, ban ? 3 : (blkWhy ? blkWhy : 2));
    int rlen = buildBlocked(dnsBuf, qend, qtype);
    totalBlocked++;
    if (c) c->blocked++;
    dnsServer.beginPacket(cip, cport);
    dnsServer.write(dnsBuf, rlen);
    dnsServer.endPacket();
  } else if (rewriteLen > 0) {
    if (statNew) statOutcome(domain, dl, (uint32_t)cip, qtype, DL_REWRITTEN);
    dnsLogAdd((uint32_t)cip, domain, dl, qtype, DL_ALLOWED, 6);
    totalRewritten++; totalAllowed++;
    if (c) c->allowed++;
    dnsServer.beginPacket(cip, cport);
    dnsServer.write(dnsBuf, rewriteLen);
    dnsServer.endPacket();
  } else {
    int slot = findFreeSlot();
    if (slot < 0) {  // pending table full - drop query
      if (statNew) statOutcome(domain, dl, (uint32_t)cip, qtype, DL_FAILED);
      dnsLogAdd((uint32_t)cip, dl ? domain : "", dl, qtype, DL_FAILED, 4);
      int rl = buildServFail(dnsBuf, qend);  // tell client to retry, don't leave it hanging
      dnsServer.beginPacket(cip, cport);
      dnsServer.write(dnsBuf, rl);
      dnsServer.endPacket();
      return true;
    }
    uint16_t origID = (dnsBuf[0] << 8) | dnsBuf[1];
    pending[slot].rawLen = qend <= DNS_QSTORE ? (uint16_t)qend : 0;
    if (pending[slot].rawLen) memcpy(pending[slot].raw, dnsBuf, pending[slot].rawLen);
    dnsBuf[0] = (slot >> 8) & 0xFF;
    dnsBuf[1] = slot & 0xFF;
    pending[slot].clientIP = (uint32_t)cip;
    pending[slot].clientPort = cport;
    pending[slot].originalID = origID;
    pending[slot].qtype = qtype;
    pending[slot].sentMs = millis();
    // Stash a truncated copy of the qname - the log entry is written when
    // the upstream reply arrives (ALLOWED) or times out (FAILED).
    pending[slot].domLen = (uint16_t)(dl < (DNS_LOG_DOM - 1) ? dl : (DNS_LOG_DOM - 1));
    if (pending[slot].domLen) memcpy(pending[slot].dom, domain, pending[slot].domLen);
    pending[slot].dom[pending[slot].domLen] = 0;
    pending[slot].statOK = statNew;
    pending[slot].active = true;
    pendingCount++;
    upstream.beginPacket(upstreamDns, DNS_PORT);
    upstream.write(dnsBuf, qlen);
    upstream.endPacket();
    totalAllowed++;
    if (c) c->allowed++;
  }
  return true;
}

// ---- TCP DNS (one query per connection) ----
WiFiServer tcpDnsServer(DNS_PORT);
WiFiClient tcpDnsClient;
static uint8_t tcpBuf[DNS_BUF_SIZE];

static int forwardUpstreamSync(uint8_t* pkt, int qlen) {
  uint16_t origID = (pkt[0] << 8) | pkt[1];
  // Random ID outside the UDP slot range (0-31) to avoid collision.
  uint16_t wid = (uint16_t)(0x100 | (esp_random() & 0xFEFF));
  if (wid < MAX_PENDING) wid |= 0x100;
  // Drain stale datagrams so a late reply is not relayed to this query.
  while (tcpUpstream.parsePacket() > 0) { uint8_t d[64]; tcpUpstream.read(d, sizeof(d)); }
  pkt[0] = (wid >> 8) & 0xFF; pkt[1] = wid & 0xFF;
  tcpUpstream.beginPacket(upstreamDns, DNS_PORT);
  tcpUpstream.write(pkt, qlen);
  tcpUpstream.endPacket();
  pkt[0] = (origID >> 8) & 0xFF; pkt[1] = origID & 0xFF;  // restore for blocked path
  uint32_t t0 = millis();
  while (millis() - t0 < UPSTREAM_TIMEOUT_MS) {
    int sz = tcpUpstream.parsePacket();
    if (sz > 0) {
      bool fromUp = (tcpUpstream.remoteIP() == upstreamDns && tcpUpstream.remotePort() == DNS_PORT);
      int n = tcpUpstream.read(pkt, DNS_BUF_SIZE);
      if (!fromUp || n < 2) continue;
      if (((pkt[0] << 8) | pkt[1]) != wid) continue;  // not ours
      pkt[0] = (origID >> 8) & 0xFF; pkt[1] = origID & 0xFF;
      return n;
    }
    // Keep UDP DNS alive while waiting: drain one UDP query/reply per
    // iteration instead of stalling the whole server for up to 2 s.
    handleDns();
    pollUpstream(dnsBuf, DNS_BUF_SIZE);
    delay(1);
  }
  return 0;
}

static bool handleTcpDns() {
  if (!tcpDnsClient || !tcpDnsClient.connected()) {
    tcpDnsClient = tcpDnsServer.accept();
    if (!tcpDnsClient) return false;
  }
  if (!tcpDnsClient.connected()) return false;
  if (tcpDnsClient.available() < 2) return false;

  uint8_t lenBuf[2];
  tcpDnsClient.read(lenBuf, 2);
  uint16_t msgLen = (lenBuf[0] << 8) | lenBuf[1];
  if (msgLen > DNS_BUF_SIZE) { tcpDnsClient.stop(); return true; }

  int total = 0;
  uint32_t t0 = millis();
  while (total < msgLen && tcpDnsClient.connected()) {
    if (tcpDnsClient.available()) {
      int n = tcpDnsClient.read(tcpBuf + total, msgLen - total);
      if (n <= 0) break;
      total += n;
    } else {
      if (millis() - t0 > UPSTREAM_TIMEOUT_MS) break;
      // Don't stall UDP DNS while waiting for slow TCP sender.
      handleDns();
      pollUpstream(dnsBuf, DNS_BUF_SIZE);
      delay(1);
    }
  }
  if (total < msgLen) { tcpDnsClient.stop(); return true; }

  char domain[256]; uint16_t qtype = 0; int qend = total;
  size_t dl = parseQuery(tcpBuf, total, domain, &qtype, &qend);
  Dev* c = getClient((uint32_t)tcpDnsClient.remoteIP());
  bool ban = c && c->banned;
  bool whitelisted = dl && inAllowlist(domain, dl);
  uint8_t blkWhy = 0;
  // No numHashes guard: custom rules must work even with no blocklist loaded.
  bool blocked = ban || (!whitelisted && blockingOn && dl && isBlocked(domain, dl, &blkWhy));
  int rewriteLen = 0;
  if (!ban && dl && qend >= 4 && tcpBuf[4] == 0 && tcpBuf[5] == 1 &&
      tcpBuf[qend - 2] == 0 && tcpBuf[qend - 1] == 1 &&
      !(tcpBuf[2] & 0xF8) && !(tcpBuf[2] & 0x80))
    rewriteLen = buildRewriteAnswer(tcpBuf, qend, qtype, domain, millis());
  if (rewriteLen > 0) blocked = false;
  uint32_t tcpClientIP = (uint32_t)tcpDnsClient.remoteIP();

  int rlen;
  if (blocked) {
    dnsLogAdd(tcpClientIP, dl ? domain : "", dl, qtype, DL_BLOCKED, ban ? 3 : (blkWhy ? blkWhy : 2));
    rlen = buildBlocked(tcpBuf, qend, qtype);
    totalBlocked++; if (c) c->blocked++;
  } else if (rewriteLen > 0) {
    rlen = rewriteLen;
    dnsLogAdd(tcpClientIP, domain, dl, qtype, DL_ALLOWED, 6);
    totalRewritten++; totalAllowed++; if (c) c->allowed++;
  } else {
    rlen = forwardUpstreamSync(tcpBuf, total);
    // TCP is synchronous: a relayed reply means ALLOWED, no reply = FAILED.
    dnsLogAdd(tcpClientIP, dl ? domain : "", dl, qtype, rlen > 0 ? DL_ALLOWED : DL_FAILED,
              rlen > 0 ? 0 : 5);
    totalAllowed++; if (c) c->allowed++;
  }
  // One query per TCP connection - count its outcome once.
  if (dl) statOutcome(domain, dl, tcpClientIP, qtype, blocked ? DL_BLOCKED :
                      (rewriteLen > 0 ? DL_REWRITTEN : (rlen > 0 ? DL_ALLOWED : DL_FAILED)));

  if (rlen > 0) {
    uint8_t lenOut[2] = { (uint8_t)(rlen >> 8), (uint8_t)(rlen & 0xFF) };
    tcpDnsClient.write(lenOut, 2);
    tcpDnsClient.write(tcpBuf, rlen);
  }
  tcpDnsClient.stop();
  return true;
}

// ---- DHCP server (optional, disabled by default) ----
WiFiUDP dhcpSock;

struct DhcpLease { uint8_t mac[6]; uint32_t ip; uint32_t expires; bool active; char hostname[33]; };
DhcpLease dhcpLeases[MAX_DHCP_LEASES];

static uint32_t dhcpPoolStart = 0;
static uint32_t dhcpPoolEnd = 0;
static uint8_t dhcpPoolLo = 100, dhcpPoolHi = 200;  // last octets, persisted

// Static leases: MAC pinned to an IP, survives reboot via /dhcp.cfg.
static const int MAX_DHCP_RES = 16;
struct DhcpReserve { uint8_t mac[6]; uint32_t ip; };
static DhcpReserve dhcpReserves[MAX_DHCP_RES];
static int numDhcpRes = 0;

// Pool addresses are kept in big-endian (network-order) integer form to match
// the manual >>24 shifts used when building DHCP packets.
static inline uint32_t ipToBE(const IPAddress& ip) {
  return ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) | ((uint32_t)ip[2] << 8) | ip[3];
}

static void initDhcpPool() {
  IPAddress local = WiFi.localIP();
  // Pool: same /24 as our own address, .100 ... .200.
  // Octet-based (no htonl tricks) so it can't spill into another subnet when
  // the base address is high (e.g. .250 + 100 must NOT become x.x+1.x).
  uint32_t net = ipToBE(local) & 0xFFFFFF00UL;
  if (net == 0) net = (192UL << 24) | (168UL << 16) | (1UL << 8);  // fallback 192.168.1.x
  dhcpPoolStart = net | dhcpPoolLo;
  dhcpPoolEnd = net | dhcpPoolHi;
}

static inline bool dhcpExpired(uint32_t now, uint32_t expires) {
  return (int32_t)(now - expires) >= 0;  // wraparound-safe
}

// Index of the active, unexpired lease for a MAC, or -1. Lazily reclaims
// expired slots so the table never hands out a stale entry.
static int dhcpLeaseSlot(const uint8_t* mac) {
  uint32_t now = millis();
  for (int i = 0; i < MAX_DHCP_LEASES; i++) {
    if (!dhcpLeases[i].active) continue;
    if (dhcpExpired(now, dhcpLeases[i].expires)) { dhcpLeases[i].active = false; continue; }
    if (memcmp(dhcpLeases[i].mac, mac, 6) == 0) return i;
  }
  return -1;
}

static uint32_t findDhcpLease(const uint8_t* mac) {
  int s = dhcpLeaseSlot(mac);
  return s >= 0 ? dhcpLeases[s].ip : 0;
}

static int dhcpResFind(const uint8_t* mac) {
  for (int i = 0; i < numDhcpRes; i++)
    if (memcmp(dhcpReserves[i].mac, mac, 6) == 0) return i;
  return -1;
}
static uint32_t dhcpResIp(const uint8_t* mac) {
  int r = dhcpResFind(mac);
  return r >= 0 ? dhcpReserves[r].ip : 0;
}

// "aa:bb:cc:dd:ee:ff" -> mac bytes. Returns false on malformed input.
static bool dhcpMacFromStr(const String& s, uint8_t* mac) {
  unsigned v[6];
  if (sscanf(s.c_str(), "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6)
    return false;
  for (int i = 0; i < 6; i++) { if (v[i] > 255) return false; mac[i] = v[i]; }
  return true;
}

// Is `be` (network-order) usable for `mac`? Skips .0/.255, our own IP, the
// gateway, and IPs held by other clients' active leases.
static bool dhcpIpFree(uint32_t be, const uint8_t* mac) {
  uint8_t last = be & 0xFF;
  if (last == 0 || last == 255) return false;
  if (be == ipToBE(WiFi.localIP()) || be == ipToBE(WiFi.gatewayIP())) return false;
  uint32_t now = millis();
  for (int i = 0; i < MAX_DHCP_LEASES; i++) {
    DhcpLease& l = dhcpLeases[i];
    if (!l.active || dhcpExpired(now, l.expires)) continue;
    if (l.ip == be) return memcmp(l.mac, mac, 6) == 0;
  }
  return true;
}

static uint32_t assignDhcpIP(const uint8_t* mac) {
  // Static reservation wins: give the pinned IP when it's usable, moving an
  // existing lease onto it if needed.
  uint32_t resIp = dhcpResIp(mac);
  if (resIp && dhcpIpFree(resIp, mac)) {
    int s = dhcpLeaseSlot(mac);
    if (s >= 0 && dhcpLeases[s].ip == resIp) return resIp;
    if (s >= 0) { dhcpLeases[s].ip = resIp; return resIp; }
    for (int i = 0; i < MAX_DHCP_LEASES; i++) {
      if (!dhcpLeases[i].active) {
        memcpy(dhcpLeases[i].mac, mac, 6);
        dhcpLeases[i].ip = resIp;
        dhcpLeases[i].expires = millis() + 86400000UL;
        dhcpLeases[i].active = true;
        dhcpLeases[i].hostname[0] = 0;
        return resIp;
      }
    }
  }
  // Existing (unexpired) lease?
  uint32_t existing = findDhcpLease(mac);
  if (existing) return existing;
  uint32_t now = millis();
  uint32_t selfBE = ipToBE(WiFi.localIP());
  uint32_t gwBE = ipToBE(WiFi.gatewayIP());
  // Find free IP in pool (skip our own IP, the gateway, and .0/.255)
  for (uint32_t candidate = dhcpPoolStart; candidate <= dhcpPoolEnd; candidate++) {
    uint8_t last = candidate & 0xFF;
    if (last == 0 || last == 255) continue;
    if (candidate == selfBE || candidate == gwBE) continue;
    bool taken = false;
    for (int i = 0; i < MAX_DHCP_LEASES; i++) {
      if (dhcpLeases[i].active) {
        if (dhcpExpired(now, dhcpLeases[i].expires)) dhcpLeases[i].active = false;
        else if (dhcpLeases[i].ip == candidate) { taken = true; break; }
      }
    }
    if (!taken) {
      // Find free lease slot
      for (int i = 0; i < MAX_DHCP_LEASES; i++) {
        if (!dhcpLeases[i].active) {
          memcpy(dhcpLeases[i].mac, mac, 6);
          dhcpLeases[i].ip = candidate;
          dhcpLeases[i].expires = now + 86400000UL;  // 24h
          dhcpLeases[i].active = true;
          return candidate;
        }
      }
    }
  }
  return 0;
}

// Clean a DHCP hostname option into `out` (outsz bytes): printable ASCII only,
// trailing dot stripped. Returns length, or 0 when unusable.
static int dhcpHostClean(const char* hn, int hnLen, char* out, int outsz) {
  int n = 0;
  for (int i = 0; i < hnLen && n < outsz - 1; i++) {
    char c = hn[i];
    if (c < 0x21 || c > 0x7E) return 0;  // spaces/control/non-ASCII: not a usable name
    out[n++] = c;
  }
  while (n > 0 && out[n - 1] == '.') n--;  // strip trailing dot (DNS-style FQDN)
  out[n] = 0;
  return n;
}

// Auto-name a client from the DHCP hostname option (12), but only when no
// alias exists yet - a user-chosen name (or a previously detected one) is
// never overwritten. Keyed by MAC so it survives IP reassignment.
static void dhcpAutoName(const uint8_t* mac, uint32_t clientIPbe, const char* hn, int hnLen) {
  if (qolMacIsZero(mac)) return;
  char nm[ALIAS_NAME_MAX + 1];
  if (!dhcpHostClean(hn, hnLen, nm, sizeof(nm))) return;
  String name(nm);
  if (!aliasNameOk(name)) return;
  // clientIPbe is network-order; aliasFind wants the IPAddress uint32 form.
  if (aliasFind(qolIpv4ToIpAddr(clientIPbe), mac).length()) return;
  char key[24];
  snprintf(key, sizeof(key), "mac:%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  aliasSet(String(key), name);
}

static bool handleDhcp() {
  int sz = dhcpSock.parsePacket();
  if (sz <= 0) return false;
  uint8_t dhcp[548];
  int len = dhcpSock.read(dhcp, sizeof(dhcp));
  if (len < 240) return true;
  if (dhcp[0] != 1) return true;  // BOOTREQUEST
  uint32_t xid = (dhcp[4] << 24) | (dhcp[5] << 16) | (dhcp[6] << 8) | dhcp[7];
  uint8_t* mac = dhcp + 28;
  // Magic cookie at offset 236
  if (dhcp[236] != 0x63 || dhcp[237] != 0x82 || dhcp[238] != 0x53 || dhcp[239] != 0x63) return true;

  uint8_t msgType = 0;
  char hostname[64]; int hnLen = 0;
  int oi = 240;
  while (oi < len && dhcp[oi] != 0xFF) {
    uint8_t opt = dhcp[oi++];
    if (opt == 0) continue;
    if (oi >= len) break;
    uint8_t optLen = dhcp[oi++];
    if (oi + optLen > len) break;  // truncated option - stop parsing
    if (opt == 53 && optLen == 1) msgType = dhcp[oi];
    else if (opt == 12 && optLen > 0 && hnLen == 0) {  // hostname
      int take = optLen < (int)sizeof(hostname) - 1 ? optLen : (int)sizeof(hostname) - 1;
      memcpy(hostname, dhcp + oi, take);
      hnLen = take;
    }
    oi += optLen;
  }
  if (msgType != 1 && msgType != 3) return true;  // only DISCOVER and REQUEST

  uint32_t clientIP = assignDhcpIP(mac);
  if (clientIP == 0) return true;
  if (hnLen) dhcpAutoName(mac, clientIP, hostname, hnLen);
  // Track the lease for the dashboard table: REQUEST (T1 renewal) extends the
  // 24h expiry, and the hostname option is kept for display.
  int ls = dhcpLeaseSlot(mac);
  if (ls >= 0) {
    if (msgType == 3) dhcpLeases[ls].expires = millis() + 86400000UL;
    if (hnLen) dhcpHostClean(hostname, hnLen, dhcpLeases[ls].hostname, sizeof(dhcpLeases[ls].hostname));
  }

  // Build response
  memset(dhcp, 0, 240);
  dhcp[0] = 2;  // BOOTREPLY
  dhcp[1] = 1;  // Ethernet
  dhcp[2] = 6;  // HLEN
  dhcp[4] = (xid >> 24) & 0xFF; dhcp[5] = (xid >> 16) & 0xFF;
  dhcp[6] = (xid >> 8) & 0xFF; dhcp[7] = xid & 0xFF;
  dhcp[10] = 0x80;  // broadcast flag
  // YIADDR (offset 16) = client IP (big-endian)
  dhcp[16] = (clientIP >> 24) & 0xFF; dhcp[17] = (clientIP >> 16) & 0xFF;
  dhcp[18] = (clientIP >> 8) & 0xFF; dhcp[19] = clientIP & 0xFF;
  // SIADDR (offset 20) = our IP
  IPAddress ourIP = WiFi.localIP();
  dhcp[20] = ourIP[0]; dhcp[21] = ourIP[1]; dhcp[22] = ourIP[2]; dhcp[23] = ourIP[3];
  // CHADDR (offset 28) = client MAC
  memcpy(dhcp + 28, mac, 6);
  // Magic cookie
  dhcp[236] = 0x63; dhcp[237] = 0x82; dhcp[238] = 0x53; dhcp[239] = 0x63;

  int o = 240;
  dhcp[o++] = 53; dhcp[o++] = 1; dhcp[o++] = (msgType == 1) ? 2 : 5;  // OFFER or ACK
  dhcp[o++] = 54; dhcp[o++] = 4; dhcp[o++] = ourIP[0]; dhcp[o++] = ourIP[1]; dhcp[o++] = ourIP[2]; dhcp[o++] = ourIP[3];
  IPAddress mask = WiFi.subnetMask();
  dhcp[o++] = 1; dhcp[o++] = 4; dhcp[o++] = mask[0]; dhcp[o++] = mask[1]; dhcp[o++] = mask[2]; dhcp[o++] = mask[3];
  IPAddress gw = WiFi.gatewayIP();
  dhcp[o++] = 3; dhcp[o++] = 4; dhcp[o++] = gw[0]; dhcp[o++] = gw[1]; dhcp[o++] = gw[2]; dhcp[o++] = gw[3];
  // DNS = our IP (so clients use the S3 for DNS)
  dhcp[o++] = 6; dhcp[o++] = 4; dhcp[o++] = ourIP[0]; dhcp[o++] = ourIP[1]; dhcp[o++] = ourIP[2]; dhcp[o++] = ourIP[3];
  // Lease time = 24h (big-endian)
  dhcp[o++] = 51; dhcp[o++] = 4; dhcp[o++] = 0; dhcp[o++] = 0; dhcp[o++] = 0x51; dhcp[o++] = 0x80;
  dhcp[o++] = 0xFF;  // end

  // DISCOVER/REQUEST come FROM 0.0.0.0 (client has no address yet), so a
  // unicast reply to remoteIP would go nowhere. Broadcast the OFFER/ACK.
  dhcpSock.beginPacket(IPAddress(255, 255, 255, 255), 68);
  dhcpSock.write(dhcp, o);
  dhcpSock.endPacket();
  return true;
}

// ---- auth (Basic Auth + CSRF token) ----
// /auth.cfg is versioned:
//   v2:     line1 "v2", line2 username, line3 "<salthex>:<verifierhex>"
//   legacy: line1 password, line2 CSRF token (ignored), line3 username
//           (absent -> "admin"). Migrated to v2 on the first boot after
//           upgrade; existing credentials keep working.
// The verifier is SHA-256(salt || password) - the plaintext password is
// never stored on flash. Network OTA cannot use a verifier (ArduinoOTA
// needs the literal password string), so OTA gets a derived high-entropy
// password shown on the dashboard's System panel instead of the login
// password. Both remain behind the same authentication.
static const char* DEFAULT_AUTH_USER = "admin";
static const char* DEFAULT_AUTH_PASS = "admin";
static const size_t AUTH_SALT_LEN = 16;
static const size_t AUTH_VERIFIER_LEN = 32;
String authUser;
static uint8_t authSalt[AUTH_SALT_LEN];
static uint8_t authVerifier[AUTH_VERIFIER_LEN];
static bool authIsDefault = true;
String authOtaPass;   // derived network-OTA password (never the login password)
String authToken;
static String authSession;  // browser session cookie token (RAM only, dies on reboot/logout/password change)

static int b64val(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}
static String b64decode(const String& in) {
  String o;
  o.reserve(in.length() * 3 / 4 + 3);
  uint32_t val = 0;
  int valb = -8;
  for (size_t i = 0; i < in.length(); i++) {
    char c = in[i];
    if (c == '=') break;
    int d = b64val(c);
    if (d < 0) continue;  // skip whitespace/garbage
    val = (val << 6) + (uint32_t)d;
    valb += 6;
    if (valb >= 0) {
      o += (char)((val >> valb) & 0xFF);
      valb -= 8;
    }
  }
  return o;
}
static void genToken() {
  // 64-bit CSRF token (16 hex chars). Regenerated every boot (and on every
  // login change) so a token leaked via browser history/logs is useless later.
  uint32_t a = esp_random(), b = esp_random();
  char t[17];
  snprintf(t, sizeof(t), "%08x%08x", (unsigned)a, (unsigned)b);
  authToken = String(t);
}
static void hexEncode(const uint8_t* in, size_t n, char* out) {
  const char* H = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) { out[i * 2] = H[in[i] >> 4]; out[i * 2 + 1] = H[in[i] & 15]; }
  out[n * 2] = 0;
}
static int hexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}
static bool hexDecode(const String& s, uint8_t* out, size_t n) {
  if (s.length() != n * 2) return false;
  for (size_t i = 0; i < n; i++) {
    int hi = hexNibble(s[i * 2]), lo = hexNibble(s[i * 2 + 1]);
    if (hi < 0 || lo < 0) return false;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return true;
}
// verifier = SHA-256(salt || password), one-shot over a small stack buffer.
static void computeVerifier(const String& pass, const uint8_t* salt, uint8_t out[AUTH_VERIFIER_LEN]) {
  uint8_t buf[AUTH_SALT_LEN + 64];
  memcpy(buf, salt, AUTH_SALT_LEN);
  size_t plen = pass.length() > 64 ? 64 : pass.length();
  memcpy(buf + AUTH_SALT_LEN, pass.c_str(), plen);
  mbedtls_sha256(buf, AUTH_SALT_LEN + plen, out, 0);
}
static bool verifyPassword(const String& pass) {
  if (pass.length() > 64) return false;  // passwords are capped at 64 - no truncation equivalence
  uint8_t v[AUTH_VERIFIER_LEN];
  computeVerifier(pass, authSalt, v);
  uint8_t diff = 0;
  for (size_t i = 0; i < AUTH_VERIFIER_LEN; i++) diff |= (uint8_t)(v[i] ^ authVerifier[i]);
  return diff == 0;
}
// Install a new credential set: fresh salt, verifier, CSRF token, derived
// OTA password. Caller is responsible for validation + persistence timing.
static void applyCredentials(const String& user, const String& pass) {
  authUser = user;
  for (size_t i = 0; i < AUTH_SALT_LEN; i++) authSalt[i] = (uint8_t)esp_random();
  computeVerifier(pass, authSalt, authVerifier);
  authIsDefault = (user == DEFAULT_AUTH_USER && pass == DEFAULT_AUTH_PASS);
  authSession = "";  // credential change kills any live session cookie
  genToken();  // old token dies with the old login
  char sh[AUTH_SALT_LEN * 2 + 1], vh[AUTH_VERIFIER_LEN * 2 + 1];
  hexEncode(authSalt, AUTH_SALT_LEN, sh);
  hexEncode(authVerifier, AUTH_VERIFIER_LEN, vh);
  authOtaPass = String(sh) + ":" + vh;
}
// Atomic-ish write: full .tmp file, then rename over the live one. A power
// loss mid-write leaves either the old or the new file, never a torn one.
static void saveAuth() {
  File fo = LittleFS.open("/auth.cfg.tmp", "w");
  if (!fo) return;
  fo.println("v2");
  fo.println(authUser);
  char sh[AUTH_SALT_LEN * 2 + 1], vh[AUTH_VERIFIER_LEN * 2 + 1];
  hexEncode(authSalt, AUTH_SALT_LEN, sh);
  hexEncode(authVerifier, AUTH_VERIFIER_LEN, vh);
  fo.print(sh); fo.print(':'); fo.println(vh);
  fo.close();
  LittleFS.rename("/auth.cfg.tmp", "/auth.cfg");
}
static bool isDefaultAuth() { return authIsDefault; }
static void resetAuthToDefaults() {
  applyCredentials(DEFAULT_AUTH_USER, DEFAULT_AUTH_PASS);
  saveAuth();
}
static void loadAuth() {
  authUser = "";
  memset(authSalt, 0, sizeof(authSalt));
  memset(authVerifier, 0, sizeof(authVerifier));
  File f = LittleFS.open("/auth.cfg", "r");
  if (f) {
    String l1 = f.readStringUntil('\n'); l1.trim();
    if (l1 == "v2") {
      authUser = f.readStringUntil('\n'); authUser.trim();
      String cred = f.readStringUntil('\n'); cred.trim();
      int colon = cred.indexOf(':');
      if (colon > 0 &&
          hexDecode(cred.substring(0, colon), authSalt, AUTH_SALT_LEN) &&
          hexDecode(cred.substring(colon + 1), authVerifier, AUTH_VERIFIER_LEN)) {
        // parsed ok
      } else {
        authUser = "";  // corrupt -> fall through to defaults
      }
    } else {
      // Legacy format: line1 password, line2 token (ignored), line3 user.
      String pass = l1;
      f.readStringUntil('\n');
      String u = f.readStringUntil('\n'); u.trim();
      if (u.length()) authUser = u;
      if (pass.length() == 0) pass = DEFAULT_AUTH_PASS;
      if (authUser.length() == 0) authUser = DEFAULT_AUTH_USER;
      for (size_t i = 0; i < AUTH_SALT_LEN; i++) authSalt[i] = (uint8_t)esp_random();
      computeVerifier(pass, authSalt, authVerifier);
      authIsDefault = (authUser == DEFAULT_AUTH_USER && pass == DEFAULT_AUTH_PASS);
      char sh[AUTH_SALT_LEN * 2 + 1], vh[AUTH_VERIFIER_LEN * 2 + 1];
      hexEncode(authSalt, AUTH_SALT_LEN, sh);
      hexEncode(authVerifier, AUTH_VERIFIER_LEN, vh);
      authOtaPass = String(sh) + ":" + vh;
      genToken();
      f.close();
      saveAuth();  // migrate to v2 immediately
      return;
    }
    f.close();
  }
  if (authUser.length() == 0) {
    applyCredentials(DEFAULT_AUTH_USER, DEFAULT_AUTH_PASS);
    // Only persist when there was nothing valid to load - an intact v2 file
    // already holds exactly this state, so rewriting it every boot is a
    // pointless flash erase cycle.
    saveAuth();
  } else {
    // v2 loaded: rebuild the derived OTA password + fresh CSRF token.
    char sh[AUTH_SALT_LEN * 2 + 1], vh[AUTH_VERIFIER_LEN * 2 + 1];
    hexEncode(authSalt, AUTH_SALT_LEN, sh);
    hexEncode(authVerifier, AUTH_VERIFIER_LEN, vh);
    authOtaPass = String(sh) + ":" + vh;
    authIsDefault = verifyPassword(DEFAULT_AUTH_PASS) && authUser == DEFAULT_AUTH_USER;
    genToken();
  }
}
static bool checkSessionCookie() {
  if (authSession.length() == 0) return false;
  String c = web.header("Cookie");
  int i = c.indexOf("ab_sess=");
  if (i < 0) return false;
  i += 8;
  int e = c.indexOf(';', i);
  return c.substring(i, e < 0 ? c.length() : e) == authSession;
}
static bool checkAuth() {
  String h = web.header("Authorization");
  if (h.startsWith("Basic ")) {
    String cred = b64decode(h.substring(6));
    int colon = cred.indexOf(':');
    if (colon > 0 && cred.substring(0, colon) == authUser &&
        verifyPassword(cred.substring(colon + 1))) return true;
  }
  // No session cookie means the login page's JS has no credentials either -
  // this is what keeps a browser logged in across page refreshes.
  return checkSessionCookie();
}
static bool checkToken() {
  // Header-only on purpose: a query-string token leaks into browser history,
  // server logs and Referer headers. All dashboard JS sends X-CSRF-Token.
  return web.header("X-CSRF-Token") == authToken;
}
static uint8_t authFails = 0;
static uint32_t lastAuthFailMs = 0;
// Tiny brute-force brake: 5 bad password attempts within 60 s -> 429 for a
// while. Browsers resend cached Basic credentials automatically, so legit
// polling doesn't trip this - only wrong-password guesses do.
// Call once per failed attempt; returns true when the brake has tripped.
static bool authBrakeTripped() {
  uint32_t now = millis();
  if ((now - lastAuthFailMs) > 60000UL) authFails = 0;
  lastAuthFailMs = now;
  if (authFails >= 5) return true;
  authFails++;
  return false;
}
static void requireAuth() {
  // Only count the brake on requests that actually presented credentials -
  // headerless hits (browser's first load, favicon, LAN scanners) must not
  // be able to lock the legit admin out with a few bare requests.
  if (web.header("Authorization").length() && authBrakeTripped()) {
    web.sendHeader("Retry-After", "30");
    web.send(429, "text/plain", "too many auth failures - retry later");
    return;
  }
  // No WWW-Authenticate challenge: browsers turn it into a native sign-in
  // popup that appears before the dashboard's own login page. checkAuth()
  // only reads the Authorization header, so API auth is unaffected.
  web.send(401, "text/plain", "auth required");
}

// ---- web server ----

static String macStr(const uint8_t* m) {
  char s[18]; snprintf(s, sizeof(s), "%02x:%02x:%02x:%02x:%02x:%02x", m[0],m[1],m[2],m[3],m[4],m[5]);
  return String(s);
}
static String jesc(const String& s) {
  String o;
  for (char ch : s) {
    if (ch == '"' || ch == '\\') { o += '\\'; o += ch; }
    else if ((uint8_t)ch < 0x20) {
      // Control chars are illegal raw inside JSON strings - escape them so
      // a hostile SSID/alias can't produce invalid JSON in stats.json.
      char u[8]; snprintf(u, sizeof(u), "\\u%04x", (uint8_t)ch); o += u;
    } else o += ch;
  }
  return o;
}
// HTML escaping for the setup portal (scanned SSIDs are attacker-controllable).
static String htmlEscape(const String& s) {
  String o;
  o.reserve(s.length());
  for (char ch : s) {
    switch (ch) {
      case '&': o += "&amp;"; break;
      case '<': o += "&lt;"; break;
      case '>': o += "&gt;"; break;
      case '"': o += "&quot;"; break;
      case '\'': o += "&#39;"; break;
      default: o += ch;
    }
  }
  return o;
}

static void handleRoot() {
  // The shell contains no device data; its API remains protected by Basic Auth and CSRF.
  const String& etag = dashboardEtag();
  if (web.header("If-None-Match") == etag) { web.send(304); return; }
  web.sendHeader("Cache-Control", "no-cache");
  web.sendHeader("ETag", etag);
  web.send_P(200, "text/html", dashboard_page::kPage);
}

// ---- blocklist signature state (verified in the signature section below) ----
static bool blSigned = false;       // live blocklist verified against BL_PUBKEY?
static bool requireSigned = false;  // when true, unsigned replacements are rejected
static String swapStatus = "not run";
static void loadSigReq();
static void saveSigReq();
static bool verifyBlocklistSig(const char* binPath, const char* sigPath);

static void handleStats() {
  if (!checkAuth()) { requireAuth(); return; }
  rewriteMaintain();
  uint32_t up = millis() / 1000;
  char ut[24];
  snprintf(ut, sizeof(ut), "%lud %luh %lum", up/86400, (up%86400)/3600, (up%3600)/60);
  size_t bloomBytesNow = bloomFilter ? ((size_t)bloomBits + 7) / 8 : 0;
  String bloomStr = bloomFilter
      ? ((bloomBytesNow >= 1024 ? String(bloomBytesNow / 1024) + " KB" : String(bloomBytesNow) + " B") +
         (bloomInPsram ? " (PSRAM)" : ""))
      : String("off");
  // Measured bloom pass rate (suffix level): flashChecks / bloomChecks.
  // Per-query flash probability is higher (~1-(1-p)^s for s suffixes).
  float bloomPass = bloomChecks ? (float)flashChecks / (float)bloomChecks : 0;
  // Filesystem usage: the blocklist swap stages "/blocklist.new" alongside
  // the live file, so peak use is ~2x the list size. Expose it so a full
  // FS fails with an honest message instead of a guru meditation.
  // Skipped while a fetch owns LittleFS - totalBytes/usedBytes walk the
  // littlefs metadata and would race the blfetch task's writes.
  if (!blUpdateBusy) updateFsUsageCache();
  size_t fsTotal = fsTotalCached;
  size_t fsUsed = fsUsedCached;

  // ~32 KB worst case (96 clients + 200 custom + 200 allow domains)
  // - reserve once instead of ~15 realloc+copy cycles on every 3 s poll.
  // temperatureRead() can return NaN if the sensor read fails - String(NaN)
  // would emit "nan" and produce invalid JSON. Clamp to -1 instead.
  float tempC = temperatureRead();
  if (!(tempC == tempC)) tempC = -1;
  String j;
  j.reserve(40960);
  j = "{\"version\":\"" + String(FIRMWARE_VERSION) + "\"" +
             ",\"single_app\":" +
#ifdef SINGLE_APP
             "true"
#else
             "false"
#endif
             + ",\"ip\":\"" + WiFi.localIP().toString() + "\",\"blocked\":" + totalBlocked +
             ",\"allowed\":" + totalAllowed + ",\"rewritten\":" + totalRewritten +
             ",\"rewriteCount\":" + numRewrites + ",\"domains\":" + numHashes +
             ",\"fstotal\":" + fsTotal + ",\"fsused\":" + fsUsed +
             ",\"fwsize\":" + ESP.getSketchSize() + ",\"fwfree\":" + ESP.getFreeSketchSpace() +
             ",\"blsize\":" + String(blocklist ? blocklist.size() : 0) +
             ",\"bloomsz\":" + String(bloomBytesNow) +
             ",\"rssi\":" + WiFi.RSSI() + ",\"temp\":" + String(tempC, 1) +
             ",\"heap\":" + ESP.getFreeHeap() + ",\"heaptop\":" + heap_caps_get_total_size(MALLOC_CAP_8BIT | MALLOC_CAP_INTERNAL) + ",\"uptime\":\"" + ut + "\"" +
             ",\"timesynced\":" + (time(nullptr) > 1600000000 ? "true" : "false") +
             ",\"bloom\":\"" + jesc(bloomStr) + "\",\"bloomChecks\":" + bloomChecks +
             ",\"bloomMisses\":" + bloomMisses + ",\"flashChecks\":" + flashChecks +
             ",\"bloomPass\":" + String(bloomPass, 4) +
             ",\"bloomFprTheory\":" + String(bloomFprTheory, 4) +
             ",\"pending\":" + pendingCount +
             ",\"dhcp\":" + (dhcpEnabled ? "true" : "false") +
             ",\"staticip\":" + (staticIpOn ? "true" : "false") +
             (staticIpOn ? ",\"sip\":\"" + staticIp.toString() + "\",\"sgw\":\"" +
               staticGw.toString() + "\",\"smask\":\"" + staticMask.toString() +
               "\",\"sdns\":\"" + staticDns.toString() + "\"" : "") +
             ",\"wifi\":\"" + jesc(WiFi.SSID()) + "\"" +
             ",\"token\":\"" + jesc(authToken) + "\"" +
             ",\"user\":\"" + jesc(authUser) + "\"" +
             ",\"defauth\":" + (isDefaultAuth() ? "true" : "false") +
             ",\"upurl\":\"" + jesc(updateUrl) + "\",\"upiv\":" + updateIntervalH +
             ",\"upstat\":\"" + jesc(updateStatus) + "\"" +
             ",\"dns\":\"" + upstreamDns.toString() + "\",\"dnsSource\":\"" + upstreamSource + "\"" +
             ",\"blocking\":" + (blockingOn ? "true" : "false") +
             ",\"resumeIn\":" + (uint32_t)(!blockingOn && resumeAt ? (resumeAt - millis()) / 1000 : 0) +
             ",\"txpower\":\"" + txPowerSetting + "\"" +
             ",\"wifips\":\"" + wifiPsSetting + "\"" +
             ",\"blsig\":\"" + (blSigned ? "signed" : "unverified") + "\"" +
             ",\"sigreq\":" + (requireSigned ? "true" : "false") +
             ",\"keyid\":\"" + BL_KEY_ID + "\"" +
             ",\"psram\":" + String((uint32_t)(ESP.getPsramSize() / 1024)) +
             ",\"psramfree\":" + String((uint32_t)(ESP.getFreePsram() / 1024)) +
             ",\"otapw\":\"" + jesc(authOtaPass) + "\"" +
             ",\"fwlatest\":\"" + jesc(fwLatestTag) + "\"" +
             ",\"fwstate\":\"" + jesc(fwCheckState) + "\"" +
             ",\"fwcheckmsg\":\"" + jesc(fwCheckMsg) + "\"" +
             ",\"fwcheckage\":" + (fwCheckMs ? (uint32_t)((millis() - fwCheckMs) / 1000) : 0) +
             ",\"reboot\":{\"m\":" + rbMode + ",\"d\":" + rbDay +
             ",\"t\":\"" + rbTimeStr() + "\",\"n\":" + rbNextInSec() + "}";
  j += ",\"clients\":[";
  for (int i = 0; i < numClients; i++) {
    Dev& c = clients[i]; IPAddress ip(c.ip);
    // MAC is only sampled once at entry creation; if ARP hadn't resolved the
    // client yet it stays zeroed forever. Retry here so it self-heals.
    if (qolMacIsZero(c.mac)) getMac(c.ip, c.mac);
    j += (i ? "," : "");
    j += "{\"ip\":\"" + ip.toString() + "\",\"mac\":\"" + macStr(c.mac) +
         "\",\"blocked\":" + c.blocked + ",\"allowed\":" + c.allowed +
         ",\"banned\":" + (c.banned ? "true" : "false");
    String nm = aliasFind(c.ip, c.mac);
    if (nm.length()) j += ",\"name\":\"" + jesc(nm) + "\"";
    j += "}";
  }
  j += "],\"custom\":[";
  for (int i = 0; i < numCustom; i++) { j += (i ? "," : ""); j += "\"" + jesc(customDom[i]) + "\""; }
  j += "],\"allow\":[";
  for (int i = 0; i < numAllow; i++) { j += (i ? "," : ""); j += "\"" + jesc(allowDom[i]) + "\""; }
  j += "],\"rewrites\":{\"max\":" + String(MAX_REWRITES) + ",\"items\":[";
  bool firstRewrite = true;
  uint32_t nowMs = millis();
  for (int i = 0; i < numRewrites; i++) {
    RewriteEntry& e = rewrites[i];
    if (!e.pending && !rewriteEntryActive(e, nowMs)) continue;
    uint32_t left = e.pending ? 0 : rewriteSecondsLeft(e, nowMs);
    String domain = e.wildcard ? "*." + String(e.domain) : String(e.domain);
    j += firstRewrite ? "" : ",";
    firstRewrite = false;
    j += "{\"d\":\"" + jesc(domain) + "\",\"t\":\"" + jesc(String(e.target)) +
         "\",\"k\":\"" + (e.kind == RW_A ? "ipv4" : e.kind == RW_AAAA ? "ipv6" : "alias") +
         "\",\"wait\":" + (e.pending ? "true" : "false") +
         ",\"s\":" + String(left) + (e.expiresUnix ? "" : ",\"forever\":true") + "}";
  }
  j += "]}}";
  web.send(200, "application/json", j);
}

// ---- DNS query log API ----
// GET /dnslog -> {"on":bool,"cap":N,"tz":min,"e":[{t,ts,ip,d,q,r,w}]} newest first.
// Ring buffer lives in RAM only; entries are small fixed-size records.
static const char* dnsLogResultStr(uint8_t r, uint8_t reason) {
  if (reason == 6) return "rewritten";  // rewrites log as DL_ALLOWED + reason 6
  return r == DL_BLOCKED ? "blocked" : r == DL_FAILED ? "failed" : "allowed";
}
static void handleDnsLog() {
  if (!checkAuth()) { requireAuth(); return; }
  if (web.method() != HTTP_GET) { web.send(405, "text/plain", "use GET"); return; }
  String j = "{\"on\":";
  j += dnsLogCollect ? "true" : "false";
  j += ",\"cap\":" + String(DNS_LOG_CAP) + ",\"tz\":" + String(tzOffsetMin) + ",\"e\":[";
  int n = dnsLogBuf ? dnsLogCount : 0;
  for (int i = 0; i < n; i++) {
    // newest first: walk backwards from head-1
    int idx = (int)((dnsLogHead + DNS_LOG_CAP - 1 - i) % DNS_LOG_CAP);
    DnsLogEnt& e = dnsLogBuf[idx];
    IPAddress ip(e.ip);
    j += (i ? "," : "");
    j += "{\"t\":" + String(e.ms / 1000) + ",\"ts\":" + String(e.ts) +
         ",\"ip\":\"" + ip.toString() + "\",\"d\":\"" + jesc(e.dom) +
         "\",\"q\":" + String(e.qtype) +
         ",\"r\":\"" + dnsLogResultStr(e.result, e.reason) + "\",\"w\":" + String(e.reason) + "}";
  }
  j += "]}";
  web.send(200, "application/json", j);
}
static void handleDnsLogClear() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  dnsLogHead = 0; dnsLogCount = 0;
  qdDirty = true;   // persist the cleared log on the next flush
  web.send(200, "text/plain", "cleared");
}
static void handleDnsLogPause() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  dnsLogCollect = !dnsLogCollect;
  web.send(200, "text/plain", dnsLogCollect ? "collecting" : "paused");
}
// POST /settz?off=<minutes east of UTC> - display offset for DNS-log dates.
static void handleSetTz() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  if (!web.hasArg("off")) { web.send(400, "text/plain", "missing off="); return; }
  long v = web.arg("off").toInt();
  if (v < -720 || v > 840) { web.send(400, "text/plain", "offset must be -720..840 minutes (UTC-12..UTC+14)"); return; }
  tzOffsetMin = (int32_t)v;
  saveTzCfg();
  // Re-arm SNTP with the new offset if the clock is already running.
  if (sntpStarted) { sntpStarted = false; sntpApply(); }
  web.send(200, "text/plain", "ok");
}

// ---- Domain query stats API ----
// GET /querystats -> {"cap":N,"e":[{"d":domain,"ip":..,"a":allowed,"b":blocked,"f":failed,"w":rewritten}]}
// Counts since boot or last reset. POST /querystatsreset clears the counters.
static void handleQueryStats() {
  if (!checkAuth()) { requireAuth(); return; }
  if (web.method() != HTTP_GET) { web.send(405, "text/plain", "use GET"); return; }
  String j = "{\"cap\":" + String(QUERYSTAT_CAP) + ",\"e\":[";
  int n = 0;
  if (queryStatBuf) {
    for (int i = 0; i < QUERYSTAT_CAP; i++) {
      BlockStatEnt& e = queryStatBuf[i];
      if (!e.dom[0]) continue;
      j += (n++ ? "," : "") + String("{\"d\":\"") + jesc(e.dom) +
           "\",\"ip\":\"" + IPAddress(e.ip).toString() +
           "\",\"q\":" + String(e.qtype) +
           ",\"a\":" + String(e.a) + ",\"b\":" + String(e.b) +
           ",\"f\":" + String(e.f) + ",\"w\":" + String(e.w) + "}";
    }
  }
  j += "]}";
  web.send(200, "application/json", j);
}
static void handleQueryStatsReset() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  if (queryStatBuf) memset(queryStatBuf, 0, sizeof(BlockStatEnt) * QUERYSTAT_CAP);
  qdDirty = true;   // persist the cleared stats on the next flush
  web.send(200, "text/plain", "reset");
}

static void handleBan() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  IPAddress ip;
  if (!ip.fromString(web.arg("ip"))) {
    web.send(400, "text/plain", "not an IPv4 address"); return;
  }
  uint32_t ipraw = (uint32_t)ip;
  bool nowBanned;
  if (isBannedIP(ipraw)) { removeBannedIP(ipraw); nowBanned = false; }
  else { addBannedIP(ipraw); nowBanned = true; }
  saveBanned();
  // Reflect in the live client table if present, but don't create a new
  // entry just to ban an unseen IP (that would waste client slots).
  for (int i = 0; i < numClients; i++)
    if (clients[i].ip == ipraw) { clients[i].banned = nowBanned; break; }
  web.send(200, "text/plain", "ok");
}

static void handleAddBlock() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  DomainRuleResult result = addCustom(web.arg("d"));
  if (result == RULE_OK) { web.send(200, "text/plain", "block rule added"); return; }
  if (result == RULE_INVALID) web.send(400, "text/plain", "not a valid domain name");
  else if (result == RULE_DUPLICATE) web.send(409, "text/plain", "domain is already blocked");
  else if (result == RULE_FULL) web.send(507, "text/plain", "blacklist is full (200 domains)");
  else web.send(500, "text/plain", "could not save blacklist to flash");
}
static void handleUnblock() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  DomainRuleResult result = removeCustom(web.arg("d"));
  if (result == RULE_OK) web.send(200, "text/plain", "block rule removed");
  else if (result == RULE_INVALID) web.send(400, "text/plain", "not a valid domain name");
  else if (result == RULE_NOT_FOUND) web.send(404, "text/plain", "no such blacklist rule");
  else web.send(500, "text/plain", "could not save blacklist to flash");
}
static void handleAllowAdd() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  DomainRuleResult result = addAllow(web.arg("d"));
  if (result == RULE_OK) { web.send(200, "text/plain", "allow rule added"); return; }
  if (result == RULE_INVALID) web.send(400, "text/plain", "not a valid domain name");
  else if (result == RULE_DUPLICATE) web.send(409, "text/plain", "domain is already allowed");
  else if (result == RULE_FULL) web.send(507, "text/plain", "whitelist is full (200 domains)");
  else web.send(500, "text/plain", "could not save whitelist to flash");
}
static void handleAllowDel() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  DomainRuleResult result = removeAllow(web.arg("d"));
  if (result == RULE_OK) web.send(200, "text/plain", "allow rule removed");
  else if (result == RULE_INVALID) web.send(400, "text/plain", "not a valid domain name");
  else if (result == RULE_NOT_FOUND) web.send(404, "text/plain", "no such whitelist rule");
  else web.send(500, "text/plain", "could not save whitelist to flash");
}

static void handleDhcpToggle() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  dhcpEnabled = !dhcpEnabled;
  saveDhcpCfg();
  if (dhcpEnabled) {
    initDhcpPool();
    dhcpSock.begin(DHCP_PORT);
    web.send(200, "text/plain", "DHCP enabled - disable your router's DHCP!");
  } else {
    dhcpSock.stop();
    web.send(200, "text/plain", "DHCP disabled");
  }
}

// GET /dhcp/leases -> {"pool":"a.b.c.d-e.f.g.h","leases":[{ip,mac,host,name?,left}]}
// Router-style client list for the dashboard's DHCP table.
static void handleDhcpLeases() {
  if (!checkAuth()) { requireAuth(); return; }
  uint32_t now = millis();
  String j = "{\"pool\":\"";
  if (dhcpPoolStart && dhcpPoolEnd) {
    IPAddress ps(dhcpPoolStart >> 24, (dhcpPoolStart >> 16) & 255, (dhcpPoolStart >> 8) & 255, dhcpPoolStart & 255);
    IPAddress pe(dhcpPoolEnd >> 24, (dhcpPoolEnd >> 16) & 255, (dhcpPoolEnd >> 8) & 255, dhcpPoolEnd & 255);
    j += ps.toString() + "-" + pe.toString();
  }
  j += "\",\"lo\":" + String(dhcpPoolLo) + ",\"hi\":" + String(dhcpPoolHi) + ",\"leases\":[";
  bool first = true;
  for (int i = 0; i < MAX_DHCP_LEASES; i++) {
    DhcpLease& l = dhcpLeases[i];
    if (!l.active) continue;
    if (dhcpExpired(now, l.expires)) { l.active = false; continue; }
    IPAddress ip(l.ip >> 24, (l.ip >> 16) & 255, (l.ip >> 8) & 255, l.ip & 255);
    int32_t left = (int32_t)(l.expires - now) / 1000;
    if (left < 0) left = 0;
    if (!first) j += ',';
    first = false;
    j += "{\"ip\":\"" + ip.toString() + "\",\"mac\":\"" + macStr(l.mac) +
         "\",\"host\":\"" + jesc(String(l.hostname)) + "\",\"left\":" + String(left) +
         (dhcpResFind(l.mac) >= 0 ? ",\"res\":true" : "");
    String nm = aliasFind(qolIpv4ToIpAddr(l.ip), l.mac);
    if (nm.length()) j += ",\"name\":\"" + jesc(nm) + "\"";
    j += "}";
  }
  j += "],\"res\":[";
  first = true;
  for (int i = 0; i < numDhcpRes; i++) {
    IPAddress ip(dhcpReserves[i].ip >> 24, (dhcpReserves[i].ip >> 16) & 255,
                 (dhcpReserves[i].ip >> 8) & 255, dhcpReserves[i].ip & 255);
    if (!first) j += ',';
    first = false;
    j += "{\"mac\":\"" + macStr(dhcpReserves[i].mac) + "\",\"ip\":\"" + ip.toString() + "\"";
    String nm = aliasFind(qolIpv4ToIpAddr(dhcpReserves[i].ip), dhcpReserves[i].mac);
    if (nm.length()) j += ",\"name\":\"" + jesc(nm) + "\"";
    j += "}";
  }
  j += "]}";
  web.send(200, "application/json", j);
}

// Index of an active lease identified by MAC ("aa:bb:..") or dotted IP, else -1.
static int dhcpFindLeaseCtl() {
  uint8_t mac[6];
  String macS = web.arg("mac");
  if (macS.length() && dhcpMacFromStr(macS, mac)) {
    int s = dhcpLeaseSlot(mac);
    if (s >= 0) return s;
  }
  IPAddress ip;
  String ipS = web.arg("ip");
  if (ipS.length() && ip.fromString(ipS)) {
    uint32_t be = ipToBE(ip), now = millis();
    for (int i = 0; i < MAX_DHCP_LEASES; i++) {
      DhcpLease& l = dhcpLeases[i];
      if (!l.active) continue;
      if (dhcpExpired(now, l.expires)) { l.active = false; continue; }
      if (l.ip == be) return i;
    }
  }
  return -1;
}

// POST /dhcp/lease  op=release|renew, mac= or ip=
static void handleDhcpLeaseCtl() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  int s = dhcpFindLeaseCtl();
  if (s < 0) { web.send(404, "text/plain", "no such lease"); return; }
  String op = web.arg("op");
  if (op == "release") {
    dhcpLeases[s].active = false;
    web.send(200, "text/plain", "Lease released - client gets a fresh address on next renew");
  } else if (op == "renew") {
    dhcpLeases[s].expires = millis() + 86400000UL;
    web.send(200, "text/plain", "Lease renewed for 24h");
  } else {
    web.send(400, "text/plain", "unknown op");
  }
}

// POST /dhcp/pool  lo=N&hi=N - last octets of the assignable range (.lo-.hi
// inside the device's /24). Applies immediately; existing leases keep their
// addresses until they expire.
static void handleDhcpPool() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  int lo = web.arg("lo").toInt(), hi = web.arg("hi").toInt();
  if (lo < 1 || lo > 254 || hi < 1 || hi > 254 || lo > hi) {
    web.send(400, "text/plain", "pool must be 1-254 with start <= end"); return;
  }
  dhcpPoolLo = lo; dhcpPoolHi = hi;
  saveDhcpCfg();
  initDhcpPool();
  web.send(200, "text/plain", "Pool set to ." + String(lo) + "-." + String(hi));
}

// POST /dhcp/reserve  mac=&ip= - pin a MAC to an address (add or update).
static void handleDhcpReserve() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  uint8_t mac[6];
  if (!dhcpMacFromStr(web.arg("mac"), mac)) { web.send(400, "text/plain", "bad mac"); return; }
  IPAddress ip;
  if (!ip.fromString(web.arg("ip"))) { web.send(400, "text/plain", "bad ip"); return; }
  uint32_t be = ipToBE(ip);
  // Must live in the device's /24, outside .0/.255, and not be the device or
  // gateway itself.
  uint32_t net = ipToBE(WiFi.localIP()) & 0xFFFFFF00UL;
  uint8_t last = be & 0xFF;
  if ((be & 0xFFFFFF00UL) != net || last == 0 || last == 255 ||
      be == ipToBE(WiFi.localIP()) || be == ipToBE(WiFi.gatewayIP())) {
    web.send(400, "text/plain", "ip must be a usable address in this subnet"); return;
  }
  int r = dhcpResFind(mac);
  if (r < 0) {
    if (numDhcpRes >= MAX_DHCP_RES) { web.send(400, "text/plain", "reservation table full"); return; }
    r = numDhcpRes++;
    memcpy(dhcpReserves[r].mac, mac, 6);
  }
  dhcpReserves[r].ip = be;
  // An active lease for this MAC moves onto the reserved address when free.
  int s = dhcpLeaseSlot(mac);
  if (s >= 0 && dhcpLeases[s].ip != be && dhcpIpFree(be, mac)) dhcpLeases[s].ip = be;
  saveDhcpCfg();
  web.send(200, "text/plain", "Reserved " + ip.toString() + " for " + macStr(mac));
}

// POST /dhcp/unreserve  mac= - drop a static lease.
static void handleDhcpUnreserve() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  uint8_t mac[6];
  if (!dhcpMacFromStr(web.arg("mac"), mac)) { web.send(400, "text/plain", "bad mac"); return; }
  int r = dhcpResFind(mac);
  if (r < 0) { web.send(404, "text/plain", "no such reservation"); return; }
  for (int i = r; i < numDhcpRes - 1; i++) dhcpReserves[i] = dhcpReserves[i + 1];
  numDhcpRes--;
  saveDhcpCfg();
  web.send(200, "text/plain", "Reservation removed");
}

// Static IP for the device's own STA link. Saved only - takes effect on the
// next WiFi (re)connect so the current session isn't dropped mid-request.
static void handleSetStaticIp() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  if (web.arg("on") != "1") {
    staticIpOn = false;
    saveStaticIpCfg();
    web.send(200, "text/plain", "static IP disabled - DHCP on next WiFi connect");
    return;
  }
  IPAddress ip, gw, mk, dn;
  if (!ip.fromString(web.arg("ip")) || ip == IPAddress(0, 0, 0, 0)) {
    web.send(400, "text/plain", "invalid IP address"); return;
  }
  if (!gw.fromString(web.arg("gw")) || gw == IPAddress(0, 0, 0, 0)) {
    web.send(400, "text/plain", "invalid gateway"); return;
  }
  if (!mk.fromString(web.arg("mask")) || mk == IPAddress(0, 0, 0, 0) ||
      mk == IPAddress(255, 255, 255, 255)) {
    web.send(400, "text/plain", "invalid subnet mask"); return;
  }
  String d = web.arg("dns"); d.trim();
  if (d.length() && !dn.fromString(d)) {
    web.send(400, "text/plain", "invalid DNS address"); return;
  }
  staticIp = ip; staticGw = gw; staticMask = mk;
  staticDns = d.length() ? dn : gw;
  staticIpOn = true;
  saveStaticIpCfg();
  web.send(200, "text/plain", "static IP saved - applies on next WiFi connect or reboot");
}

static void handleSetWifi() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  String ssid = web.arg("ssid");
  String pass = web.arg("pass");
  if (ssid.length() == 0) { web.send(400, "text/plain", "missing ssid"); return; }
  saveWifiCfg(ssid, pass);
  web.send(200, "text/plain", "saved - rebooting...");
  delay(500);
  ESP.restart();
}

static void handleSigRequire() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  requireSigned = !requireSigned;
  saveSigReq();
  web.send(200, "text/plain", requireSigned ? "signature required" : "signatures optional");
}

// ---- blocklist swap (shared by upload + remote fetch) ----
static void buildPsramBloomFromFlash(File& f) {
  uint32_t bb = pickPsramBloomBits(numHashes);
  if (bb == 0) {
    LOGN("[bl] PSRAM unavailable for bloom - running without bloom");
    return;
  }
  uint8_t k = optimalBloomK(numHashes, bb);
  size_t bytes = ((size_t)bb + 7) / 8;
  uint8_t* buf = (uint8_t*)heap_caps_calloc(1, bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!buf) {
    LOG("[bl] PSRAM bloom calloc(%u) failed - running without bloom\n", (unsigned)bytes);
    return;
  }
  uint32_t t0 = millis();
  const uint32_t mask = bb - 1;  // pickPsramBloomBits always returns a power of 2
  static const uint32_t CHUNK_HASHES = 512;  // 2560 B stack buffer
  uint8_t raw[CHUNK_HASHES * HASH_BYTES];
  if (!f.seek(hashTableOffset)) {
    free(buf);
    LOGN("[bl] PSRAM bloom seek failed - running without bloom");
    return;
  }
  uint32_t seen = 0;
  uint32_t chunks = 0;
  while (seen < numHashes) {
    uint32_t wantH = numHashes - seen;
    if (wantH > CHUNK_HASHES) wantH = CHUNK_HASHES;
    size_t wantB = (size_t)wantH * HASH_BYTES;
    int got = f.read(raw, wantB);
    if (got != (int)wantB) {
      free(buf);
      LOGN("[bl] PSRAM bloom short read - running without bloom");
      return;
    }
    for (uint32_t j = 0; j < wantH; j++) {
      const uint8_t* p = raw + j * HASH_BYTES;
      uint64_t h40 = 0;
      for (int b = 0; b < HASH_BYTES; b++) h40 |= (uint64_t)p[b] << (8 * b);
      uint64_t h64 = splitmix64(h40);
      uint32_t h1 = (uint32_t)(h64 & 0xFFFFFFFF);
      uint32_t h2 = (uint32_t)(h64 >> 32);
      if (h2 == 0) h2 = 0xFFFFFFFF;
      for (uint8_t i = 0; i < k; i++) {
        uint32_t pos = (uint32_t)(((uint64_t)h1 + (uint64_t)i * h2) & mask);
        buf[pos >> 3] |= (uint8_t)(1U << (pos & 7));
      }
    }
    seen += wantH;
    esp_task_wdt_reset();
    if ((++chunks & 63U) == 0) yield();
  }
  bloomFilter = buf;
  bloomBits = bb;
  bloomK = k;
  bloomInPsram = true;
  bloomFromH40 = true;
  bloomFprTheory = bloomTheoryFpr(numHashes, bloomBits, bloomK);
  LOG("[bl] built PSRAM bloom: %u KB (k=%u, FPR ~%.2f%%) from %lu hashes in %lu ms\n",
      (unsigned)(bytes / 1024), (unsigned)bloomK, (double)(bloomFprTheory * 100.0f),
      (unsigned long)numHashes, (unsigned long)(millis() - t0));
}

static void loadBloomFromBlocklist(File& f) {
  if (bloomFilter) { free(bloomFilter); bloomFilter = nullptr; }
  bloomBits = 0; bloomK = 0;
  bloomInPsram = false; bloomFromH40 = false; bloomFprTheory = 0;
  numHashes = 0;
  hashTableOffset = BL_HEADER_SIZE;
  if (!f) return;
  uint8_t hdr[BL_HEADER_SIZE];
  f.seek(0);
  if (f.read(hdr, BL_HEADER_SIZE) != BL_HEADER_SIZE) return;
  if (memcmp(hdr, BL_MAGIC, 4) != 0) { LOGN("[bl] bad magic"); return; }
  if (hdr[4] != BL_VERSION) { LOGN("[bl] wrong version"); return; }
  if (hdr[5] != HASH_BYTES) { LOGN("[bl] wrong hash_bytes"); return; }
  uint32_t nh = hdr[6] | (hdr[7] << 8) | (hdr[8] << 16) | (hdr[9] << 24);
  uint32_t bb = hdr[10] | (hdr[11] << 8) | (hdr[12] << 16) | (hdr[13] << 24);
  uint8_t k = hdr[14];
  if (bb > 64UL * 1024 * 1024 || k > 30) {
    LOGN("[bl] unreasonable bloom parameters - ignoring");
    return;
  }
  size_t bloomBytes = (bb + 7) / 8;
  // Sanity-check sizes against the actual file before trusting the header.
  size_t fsz = f.size();
  if (nh > (fsz < BL_HEADER_SIZE + bloomBytes ? 0 : (fsz - BL_HEADER_SIZE - bloomBytes) / HASH_BYTES)) {
    LOGN("[bl] impossible hash count - ignoring");
    return;
  }
  if (fsz < BL_HEADER_SIZE + bloomBytes + (size_t)nh * HASH_BYTES) {
    LOGN("[bl] truncated file - ignoring");
    return;
  }
  numHashes = nh;
  bloomBits = bb;
  bloomK = k;
  hashTableOffset = BL_HEADER_SIZE + bloomBytes;
  // New list -> reset runtime counters and refresh theory estimate.
  bloomChecks = 0; bloomMisses = 0; flashChecks = 0; cacheClear();
  // Prefer a PSRAM bloom rebuilt from the flash hash table: it is sized
  // for ~1% FPR regardless of list size. A small embedded bloom (e.g.
  // 128 KB for 1.7M domains -> ~80% FPR) lets nearly every lookup fall
  // through to a LittleFS binary search, which saturates the device
  // under router-level DNS load. Embedded bloom remains the fallback
  // when PSRAM is unavailable.
  if (numHashes > 0) buildPsramBloomFromFlash(f);
  if (!bloomFilter && bloomBits > 0 && bloomK > 0) {
    bloomFromH40 = false;
    bloomFprTheory = bloomTheoryFpr(numHashes, bloomBits, bloomK);
    bloomFilter = allocBloom(bloomBytes);
    if (bloomFilter) {
      // Chunked + WDT feed: a multi-MB LittleFS read in one call can stall
      // the loop long enough to trip the task watchdog on big lists.
      size_t got = 0;
      while (got < bloomBytes) {
        size_t want = bloomBytes - got;
        if (want > 8192) want = 8192;
        size_t n = f.read(bloomFilter + got, want);
        if (n == 0) break;
        got += n;
        esp_task_wdt_reset();
      }
      if (got != bloomBytes) {
        LOGN("[bl] bloom short read - running without bloom");
        free(bloomFilter); bloomFilter = nullptr;
        bloomBits = 0; bloomK = 0; bloomFprTheory = 0;
      }
    } else {
      LOGN("[bl] bloom malloc failed - running without bloom (lookups still correct)");
      bloomBits = 0; bloomK = 0; bloomFprTheory = 0;
    }
    // NOTE: hashTableOffset always skips the on-disk bloom bytes,
    // even when the RAM bloom is absent, so inFlash() stays aligned.
  }
}

// ---- blocklist signature (ECDSA P-256, DER) ----
// (blSigned / requireSigned / swapStatus + load/save/verify prototypes live
// above handleStats; definitions of load/save/verify follow here.)

static void loadSigReq() {
  File f = LittleFS.open("/sigreq.cfg", "r");
  if (!f) return;
  String v = f.readStringUntil('\n'); v.trim();
  requireSigned = (v == "1");
  f.close();
}
static void saveSigReq() {
  File f = LittleFS.open("/sigreq.cfg", "w");
  if (!f) return;
  f.println(requireSigned ? "1" : "0");
  f.close();
}

// Stream SHA-256 over a LittleFS file (never loads the whole 700 KB into RAM).
// mbedtls 2.x uses *_ret (int), 3.x uses non-_ret (int); the old non-_ret
// void wrappers exist only on 2.x. Branch on the version number.
static bool sha256File(const char* path, uint8_t out[32]) {
  File f = LittleFS.open(path, "r");
  if (!f) return false;
  static uint8_t chunk[2048];
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
  bool ok = (mbedtls_sha256_starts(&ctx, 0) == 0);
  while (ok && f.available()) {
    size_t n = f.read(chunk, sizeof(chunk));
    esp_task_wdt_reset();  // multi-MB hash pass must not trip the watchdog
    if (n == 0) break;
    if (mbedtls_sha256_update(&ctx, chunk, n) != 0) ok = false;
  }
  if (ok && mbedtls_sha256_finish(&ctx, out) != 0) ok = false;
#else
  bool ok = (mbedtls_sha256_starts_ret(&ctx, 0) == 0);
  while (ok && f.available()) {
    size_t n = f.read(chunk, sizeof(chunk));
    esp_task_wdt_reset();
    if (n == 0) break;
    if (mbedtls_sha256_update_ret(&ctx, chunk, n) != 0) ok = false;
  }
  if (ok && mbedtls_sha256_finish_ret(&ctx, out) != 0) ok = false;
#endif
  mbedtls_sha256_free(&ctx);
  f.close();
  return ok;
}

// Minimal DER ECDSA-signature parser (SEQUENCE { INTEGER r, INTEGER s }).
// Avoids mbedtls_ecdsa_context internals, which became opaque in mbedtls 3.x.
static bool parseDerSig(const uint8_t* sig, size_t slen, mbedtls_mpi* r, mbedtls_mpi* s) {
  if (slen < 8 || sig[0] != 0x30) return false;
  size_t pos = 1;
  size_t seqLen = sig[pos++];
  if (seqLen & 0x80) {
    size_t nLen = seqLen & 0x7f;
    if (nLen == 0 || nLen > 2 || pos + nLen > slen) return false;
    seqLen = 0;
    for (size_t i = 0; i < nLen; i++) seqLen = (seqLen << 8) | sig[pos++];
  }
  if (pos + seqLen != slen) return false;
  if (pos >= slen || sig[pos++] != 0x02) return false;
  if (pos >= slen) return false;
  size_t rLen = sig[pos++];
  if (rLen == 0 || pos + rLen > slen) return false;
  const uint8_t* rBuf = sig + pos;
  pos += rLen;
  if (pos >= slen || sig[pos++] != 0x02) return false;
  if (pos >= slen) return false;
  size_t sLen = sig[pos++];
  if (sLen == 0 || pos + sLen > slen) return false;
  const uint8_t* sBuf = sig + pos;
  pos += sLen;
  if (pos != slen) return false;
  if (mbedtls_mpi_read_binary(r, rBuf, rLen) != 0) return false;
  if (mbedtls_mpi_read_binary(s, sBuf, sLen) != 0) return false;
  return true;
}

static bool verifyBlocklistSig(const char* binPath, const char* sigPath) {
  File sf = LittleFS.open(sigPath, "r");
  if (!sf) return false;
  size_t slen = sf.size();
  if (slen == 0 || slen > MAX_SIG_SIZE) { sf.close(); return false; }
  uint8_t sig[MAX_SIG_SIZE];
  size_t n = sf.read(sig, slen);
  sf.close();
  if (n != slen) return false;
  uint8_t hash[32];
  if (!sha256File(binPath, hash)) return false;
  mbedtls_ecp_group grp;
  mbedtls_ecp_point Q;
  mbedtls_mpi r, s;
  mbedtls_ecp_group_init(&grp);
  mbedtls_ecp_point_init(&Q);
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);
  bool ok = false;
  if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
      mbedtls_ecp_point_read_binary(&grp, &Q, BL_PUBKEY, sizeof(BL_PUBKEY)) == 0 &&
      mbedtls_ecp_check_pubkey(&grp, &Q) == 0 &&
      parseDerSig(sig, slen, &r, &s) &&
      mbedtls_ecdsa_verify(&grp, hash, sizeof(hash), &Q, &r, &s) == 0) {
    ok = true;
  }
  mbedtls_ecp_group_free(&grp);
  mbedtls_ecp_point_free(&Q);
  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&s);
  return ok;
}

static void reopenBlocklist() {
  if (blocklist) blocklist.close();
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  loadBloomFromBlocklist(blocklist);
  blSigned = blocklist && LittleFS.exists(BLOCKLIST_SIG_PATH) &&
             verifyBlocklistSig(BLOCKLIST_PATH, BLOCKLIST_SIG_PATH);
  if (blocklist) LOG("[bl] %lu domains, bloom %lu bits k=%u (%s), theory FPR %.2f%%, %s\n",
                     (unsigned long)numHashes, (unsigned long)bloomBits, (unsigned)bloomK,
                     bloomFilter ? (bloomInPsram ? "PSRAM" : "SRAM") : "off",
                     (double)(bloomFprTheory * 100.0f), blSigned ? "signed" : "unverified");
}
static void beginBlocklistSwap() {
  // Drop the live list up front: staging then needs only ~1x the file size
  // instead of ~2x, so lists up to nearly the whole LittleFS partition fit
  // (previously ~5.9 MB max for upload/OTA). Trade-off: a failed or
  // interrupted download leaves NO blocklist until the next success - but
  // custom rules still apply (numHashes==0 no longer gates them) and the
  // remote fetch retries every 60 s on an empty list, so it self-heals.
  //
  // IMPORTANT: close the File FIRST - esp_littlefs refuses to unlink an
  // open file ("Has open FD"), so removing while `blocklist` is open
  // silently kept the old list and forced ~2x staging space -> full FS.
  if (blocklist) { blocklist.close(); }
  LittleFS.remove(BLOCKLIST_PATH);
  LittleFS.remove(BLOCKLIST_SIG_PATH);
  LittleFS.remove("/blocklist.new");
  LittleFS.remove("/blocklist.new.sig");
  reopenBlocklist();  // open fails -> numHashes=0, bloom freed
}
static bool commitNewBlocklist() {
  File f = LittleFS.open("/blocklist.new", "r");
  size_t sz = f ? f.size() : 0;
  if (f) f.close();
  // Validate: must have header with correct magic + version + hash_bytes,
  // exact expected size, and at least one hash (reject empty/corrupt feeds
  // that would silently disable blocking).
  bool ok = false;
  swapStatus = "bad data";
  if (sz >= BL_HEADER_SIZE) {
    File chk = LittleFS.open("/blocklist.new", "r");
    uint8_t hdr[BL_HEADER_SIZE];
    if (chk.read(hdr, BL_HEADER_SIZE) == BL_HEADER_SIZE) {
      if (memcmp(hdr, BL_MAGIC, 4) == 0 && hdr[4] == BL_VERSION && hdr[5] == HASH_BYTES) {
        uint32_t nh = hdr[6] | (hdr[7] << 8) | (hdr[8] << 16) | (hdr[9] << 24);
        uint32_t bb = hdr[10] | (hdr[11] << 8) | (hdr[12] << 16) | (hdr[13] << 24);
        uint8_t k = hdr[14];
        size_t bloomBytes = ((size_t)bb + 7) / 8;
        size_t expected = BL_HEADER_SIZE + bloomBytes + (size_t)nh * HASH_BYTES;
        if (bb > 64UL * 1024 * 1024 || k > 30) {
          LOGN("[bl] unreasonable bloom parameters - rejecting");
          swapStatus = "invalid bloom parameters";
        } else
        if (sz == expected && nh > 0) {
          // Strictly-ascending check: rejects HTML error pages and corrupt
          // feeds that happen to have the right size. Streams in chunks so
          // large lists never load into RAM.
          size_t hashOff = BL_HEADER_SIZE + bloomBytes;
          chk.seek(hashOff);
          uint8_t chunk[500];
          uint64_t prev = 0;
          bool first = true, sorted = true;
          size_t seen = 0;
          while (seen < nh && sorted) {
            size_t want = (size_t)(nh - seen) * HASH_BYTES;
            if (want > sizeof(chunk)) want = sizeof(chunk) - (sizeof(chunk) % HASH_BYTES);
            int n = chk.read(chunk, want);
            esp_task_wdt_reset();  // multi-MB scan must not trip the watchdog
            if (n <= 0) { sorted = false; break; }
            for (int k = 0; k + HASH_BYTES <= n; k += HASH_BYTES) {
              uint64_t v = 0;
              for (int b = 0; b < HASH_BYTES; b++) v |= (uint64_t)chunk[k + b] << (8 * b);
              if (!first && v <= prev) { sorted = false; break; }
              prev = v; first = false; seen++;
            }
            if ((size_t)n < want && seen < nh) { sorted = false; break; }
          }
          if (sorted && seen == nh) ok = true;
          else { LOGN("[bl] not a sorted blocklist - rejecting"); swapStatus = "not a sorted blocklist"; }
        }
        else if (nh == 0) { LOGN("[bl] rejecting empty blocklist"); swapStatus = "empty blocklist"; }
        else {
          // Short write: almost always a full LittleFS (the swap stages
          // "/blocklist.new" next to the live file, so peak use is ~2x).
          LOG("[bl] truncated: got %u of %u bytes (FS %u/%u used)\n",
              (unsigned)sz, (unsigned)expected,
              (unsigned)LittleFS.usedBytes(), (unsigned)LittleFS.totalBytes());
          swapStatus = "truncated upload (" + String((unsigned)sz) + " of " +
                       String((unsigned)expected) + " bytes) - filesystem full? " +
                       "the live list + replacement need ~2x the list size free; " +
                       "use a smaller list or flash via USB (uploadfs)";
        }
      } else {
        LOGN("[bl] bad header");
      }
    }
    chk.close();
  }
  bool stagedSig = LittleFS.exists("/blocklist.new.sig");
  bool sigOk = false;
  if (ok) {
    if (stagedSig) {
      sigOk = verifyBlocklistSig("/blocklist.new", "/blocklist.new.sig");
      if (!sigOk) {
        LOGN("[bl] BAD signature - rejecting replacement");
        swapStatus = "bad signature";
        ok = false;
      }
    } else if (requireSigned) {
      LOGN("[bl] signature required but missing - rejecting replacement");
      swapStatus = "signature required";
      ok = false;
    }
  }
  if (ok) {
    if (blocklist) blocklist.close();
    LittleFS.remove(BLOCKLIST_PATH);
    LittleFS.rename("/blocklist.new", BLOCKLIST_PATH);
    if (stagedSig) {
      LittleFS.remove(BLOCKLIST_SIG_PATH);
      LittleFS.rename("/blocklist.new.sig", BLOCKLIST_SIG_PATH);
    } else {
      LittleFS.remove(BLOCKLIST_SIG_PATH);  // don't let a stale sig imply trust
    }
    blSigned = stagedSig && sigOk;
    swapStatus = blSigned ? ("ok: " + String(numHashes) + " domains, signed (" + BL_KEY_ID + ")")
                          : ("ok: " + String(numHashes) + " domains, UNVERIFIED");
    reopenBlocklist();  // reloads hashes + re-verifies, sets blSigned authoritatively
    swapStatus = "ok: " + String(numHashes) + " domains, " + (blSigned ? "signed" : "UNVERIFIED");
  } else {
    LittleFS.remove("/blocklist.new");
    LittleFS.remove("/blocklist.new.sig");
    // Live blocklist was never touched - keep serving it. Reopen only if
    // somehow left closed (e.g. first boot with no live file).
    if (!blocklist) reopenBlocklist();
  }
  return ok;
}

// ---- OTA blocklist update (browser upload: .bin + optional .sig) ----
// Remote-fetch state shared between loopTask and the blfetch task. The task
// only downloads to /blocklist.new(.sig); all blocklist/bloom mutation stays
// on loopTask (requestBlocklistUpdate drops the live list, finishBlocklistUpdate
// commits) so the DNS hot path never races the swap.
// blDlDone/blDlOk/blDlBytes/blDlTotal/blDlUrl/blDlMsg are the task->loopTask
// handoff; blUpdateBusy itself is declared near rewriteMaintain (above).
static volatile bool blDlDone = false;      // task finished network phase
static volatile bool blDlOk = false;
static volatile bool blDlUpload = false;    // staging came from raw upload, not remote fetch
static volatile uint32_t blDlBytes = 0, blDlTotal = 0;
static String blDlUrl, blDlMsg;
static bool upOk = false;
static bool upGotBin = false;
static bool upWriteErr = false;  // LittleFS write failed mid-upload (FS full)
static bool upBlocked = false;   // upload refused: remote fetch staging in progress
static File upFile;
static bool upIsSig = false;
static void handleUploadDone() {
  esp_task_wdt_reset();  // commit scan below is long - keep the watchdog fed
  if (upBlocked) {
    // Refused at UPLOAD_FILE_START because a remote fetch owns the staging
    // files - nothing was written, just report it.
    upBlocked = false;
    web.send(409, "text/plain", "rejected: remote blocklist update in progress - try again when it finishes");
    return;
  }
  bool doCommit = upGotBin;
  upGotBin = false;  // consumed - a later request without a .bin must not commit
  if (upWriteErr) {
    upWriteErr = false;
    LittleFS.remove("/blocklist.new");
    LittleFS.remove("/blocklist.new.sig");
    LOGN("[ota] write error - filesystem full?");
    web.send(500, "text/plain",
             "rejected: filesystem full - the live list + replacement need "
             "~2x the list size free; use a smaller list or flash via USB (uploadfs)");
    return;
  }
  upWriteErr = false;
  if (!doCommit) {
    LittleFS.remove("/blocklist.new.sig");
    web.send(upOk ? 200 : 400, "text/plain",
             upOk ? "ok" : "rejected: upload the blocklist .bin (optional .sig alongside)");
    return;
  }
  upOk = commitNewBlocklist();
  LOG("[ota] %s -> %lu domains\n", upOk ? "OK" : "REJECTED", (unsigned long)numHashes);
  web.send(upOk ? 200 : 500, "text/plain",
           upOk ? ("ok: " + swapStatus) : ("rejected: " + swapStatus));
}
static void handleUpload() {
  // Called once per ~1436-byte chunk inside WebServer's synchronous parse -
  // feeding the watchdog here is the ONLY thing keeping loop() alive during
  // a multi-minute upload (delay() in the parser does not feed it).
  esp_task_wdt_reset();
  HTTPUpload& u = web.upload();
  // Auth is checked on every stage (headers persist for the whole request),
  // but a response is only sent on START - answering mid-stream corrupts uploads.
  if (!checkAuth()) { if (u.status == UPLOAD_FILE_START) requireAuth(); return; }
  if (!checkToken()) { if (u.status == UPLOAD_FILE_START) web.send(403, "text/plain", "bad token"); return; }
  switch (u.status) {
    case UPLOAD_FILE_START:
      upOk = false;
      upWriteErr = false;
      upBlocked = false;
      upIsSig = u.filename.endsWith(".sig");
      if (upFile) upFile.close();
      if (blUpdateBusy) {
        // A remote fetch is writing /blocklist.new* from a background task -
        // opening the same staging files here would corrupt both updates.
        upBlocked = true;
        LOGN("[ota] rejected: remote blocklist update in progress");
      } else if (upIsSig) {
        upFile = LittleFS.open("/blocklist.new.sig", "w");
      } else {
        beginBlocklistSwap();  // fresh request: drop any previous staging
        upGotBin = true;
        upFile = LittleFS.open("/blocklist.new", "w");
      }
      LOG("[ota] receiving %s\n", u.filename.c_str());
      break;
    case UPLOAD_FILE_WRITE:
      if (upFile && upFile.write(u.buf, u.currentSize) != u.currentSize) {
        upWriteErr = true;  // FS full mid-upload; commit is refused in Done
        LOGN("[ota] write failed - filesystem full?");
      }
      break;
    case UPLOAD_FILE_END:
      if (upFile) upFile.close();
      // Commit happens in handleUploadDone (after ALL files of the request).
      LOG("[ota] got %s (%u bytes)\n", upIsSig ? "sig" : "bin", u.totalSize);
      break;
    case UPLOAD_FILE_ABORTED:
      if (upFile) upFile.close();
      // Live blocklist was never touched - just drop the partial staging files.
      LittleFS.remove("/blocklist.new");
      LittleFS.remove("/blocklist.new.sig");
      upGotBin = false;
      upBlocked = false;
      LOGN("[ota] aborted");
      break;
  }
}

// ---- remote blocklist auto-update ----

static const char* DEFAULT_UPDATE_URL = "https://hatesbeingsocial.github.io/ESP32-S3-N16R8-AdBlocker/blocklist.bin";

static void normalizeUpdateUrl(String &u) {
  u.trim();
  // Dashboard placeholder shows a bare host/path; a missing scheme would
  // otherwise be fetched as plain HTTP on port 80. GitHub Pages only serves
  // HTTPS properly, so assume https when no scheme is present.
  if (u.length() && u.indexOf("://") < 0) u = "https://" + u;
}
// Host part of a URL, lower-cased, without port/brackets.
static String updateUrlHost(const String& u) {
  int schemeEnd = u.indexOf("://");
  String host = (schemeEnd >= 0) ? u.substring(schemeEnd + 3) : u;
  int slash = host.indexOf('/');
  if (slash >= 0) host = host.substring(0, slash);
  int colon = host.indexOf(':');
  // Keep IPv6 "[::1]:port" intact for the compare below, strip other ports.
  if (colon >= 0 && !(host.startsWith("[") && host.endsWith("]"))) {
    // A bare IPv6 literal contains multiple colons - don't truncate it.
    if (host.indexOf(':') == colon) host = host.substring(0, colon);
  }
  host.trim(); host.toLowerCase();
  return host;
}
// Reject URLs that point back at this device - fetching 127.0.0.1 /
// localhost blocks DNS for seconds and can never succeed (there is no
// blocklist server on this device itself). Seen in the wild via dashboard typo.
static bool isLoopbackUpdateUrl(const String& u) {
  String h = updateUrlHost(u);
  if (h == "localhost" || h == "0.0.0.0" || h == "::1" || h == "[::1]") return true;
  if (h.startsWith("127.")) return true;
  if (h == "s3adblock.local" || h == "s3adblock") return true;
  // The device's own LAN IP is just as useless a fetch target as 127.0.0.1.
  IPAddress hip;
  if (hip.fromString(h) && WiFi.status() == WL_CONNECTED && hip == WiFi.localIP()) return true;
  return false;
}
// The dashboard interval picker only offers 1/6/12/24 h - accept exactly
// that set so an API caller can't configure an interval the UI can't show.
static bool validUpdateIntervalH(long h) {
  return h == 1 || h == 6 || h == 12 || h == 24;
}
static void loadUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "r");
  if (!f) {
    updateUrl = DEFAULT_UPDATE_URL;
    return;
  }
  updateUrl = f.readStringUntil('\n'); updateUrl.trim();
  String iv = f.readStringUntil('\n'); iv.trim();
  if (iv.length()) updateIntervalH = iv.toInt();
  f.close();
  if (!updateUrl.length()) updateUrl = DEFAULT_UPDATE_URL;
  normalizeUpdateUrl(updateUrl);
  if (isLoopbackUpdateUrl(updateUrl)) {
    LOG("[remote] stored update URL points at this device (%s) - resetting to default\n",
        updateUrl.c_str());
    updateUrl = DEFAULT_UPDATE_URL;
    saveUpdateCfg();
  }
  if (!validUpdateIntervalH(updateIntervalH)) updateIntervalH = 24;
}
static void saveUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "w");
  if (!f) return;
  f.println(updateUrl); f.println(updateIntervalH); f.close();
}

static String httpErrStr(int code) {
  if (code > 0) return String(code);
  String s = HTTPClient::errorToString(code);
  if (s.length()) return String(code) + " (" + s + ")";
  return String(code);
}
static String netDiag() {
  return "wifi:" + String(WiFi.status() == WL_CONNECTED ? "up" : "down") +
         " rssi:" + String(WiFi.RSSI()) + " heap:" + String(ESP.getFreeHeap() / 1024) + "k";
}
// Append ".sig" to a blocklist URL without corrupting any ?query/#fragment.
// (GitHub release redirects land on signed release-assets URLs like
// ".../uuid?sp=r&sig=...&jwt=..." - appending ".sig" to THAT would just
// 404. The signature lives next to the original URL, e.g.
// ".../releases/latest/download/blocklist.bin.sig".)
static String sigUrlFor(const String& base) {
  String s = base;
  s.trim();
  int q = s.indexOf('?');
  if (q >= 0) s = s.substring(0, q);
  int h = s.indexOf('#');
  if (h >= 0) s = s.substring(0, h);
  if (!s.endsWith(".sig")) s += ".sig";
  return s;
}
// raw.githubusercontent.com only serves files committed to git (e.g.
// StevenBlack hosts). Release assets are NOT there - that host 404s for
// any /releases/... path. Catch it early with a helpful message instead
// of a bare "HTTP 404".
static bool isRawReleaseUrl(const String& u) {
  return u.indexOf("raw.githubusercontent.com") >= 0 && u.indexOf("/releases/") >= 0;
}
// Resolve a Location header against the request URL (RFC 9110 10.2.2).
static String resolveRedirect(const String& base, String loc) {
  loc.trim();
  if (loc.startsWith("//")) {
    int schemeEnd = base.indexOf("://");
    String scheme = (schemeEnd > 0) ? base.substring(0, schemeEnd) : "https";
    return scheme + ":" + loc;
  }
  if (loc.startsWith("/")) {
    int slashIdx = base.indexOf('/', base.indexOf("://") + 3);
    if (slashIdx > 0) return base.substring(0, slashIdx) + loc;
    return base + loc;
  }
  if (loc.indexOf("://") > 0) return loc;  // absolute URL
  // Relative reference ("other.bin" / "blocklist.bin.sig"): resolve against
  // the request path, ignoring any ?query on the base URL.
  String nosq = base;
  int q = nosq.indexOf('?');
  if (q >= 0) nosq = nosq.substring(0, q);
  int hh = nosq.indexOf('#');
  if (hh >= 0) nosq = nosq.substring(0, hh);
  int lastSlash = nosq.lastIndexOf('/');
  if (lastSlash > nosq.indexOf("://") + 2)
    return nosq.substring(0, lastSlash + 1) + loc;
  return nosq + "/" + loc;
}
static String fwUserAgent() {
  return String("S3AdBlock/") + FIRMWARE_VERSION + " ESP32HTTPClient";
}
// Network-only half of the remote blocklist update. Runs on the blfetch
// task so loop() - DNS, web, watchdog - stays responsive during the
// multi-minute download (previously the synchronous fetch blocked loop()
// inside the HTTP handler: unfed TLS/GET stalls tripped the 30 s task
// watchdog -> reboot, and the browser lost the connection). It writes ONLY
// /blocklist.new(.sig): requestBlocklistUpdate() drops the live list and
// finishBlocklistUpdate() validates+commits on loopTask, so all
// blocklist/bloom state stays single-threaded.
static bool fetchBlocklistNet(String url, String& status,
                              volatile uint32_t& progBytes,
                              volatile uint32_t& progTotal) {
  url.trim();
  if (!url.length()) url = DEFAULT_UPDATE_URL;
  normalizeUpdateUrl(url);
  if (isLoopbackUpdateUrl(url)) {
    status = "rejected: update URL points at this device (" + url + ") - use the GitHub Pages or releases URL [" + netDiag() + "]";
    LOG("[remote] %s\n", status.c_str());
    return false;
  }
  if (WiFi.status() != WL_CONNECTED) {
    status = "wifi not connected [" + netDiag() + "]";
    LOG("[remote] %s\n", status.c_str());
    return false;
  }
  String requestedUrl = url;
  if (isRawReleaseUrl(requestedUrl)) {
    status = "raw.githubusercontent.com can't serve release assets (HTTP 404) - use "
                   "the GitHub Pages blocklist URL or a release-asset download URL "
                   "[" + netDiag() + "]";
    LOG("[remote] %s\n", status.c_str());
    return false;
  }
  String currentUrl = requestedUrl;
  const int maxHops = 6;  // github latest -> versioned -> release-assets = 2 hops; keep headroom
  static const char* headerKeys[] = {"Location"};

  for (int hop = 0; hop < maxHops; hop++) {
    LOG("[remote] hop %d GET %s [%s]\n", hop, currentUrl.c_str(), netDiag().c_str());
    // Fast DNS pre-check so a resolver loop shows up as "DNS failed"
    // instead of a cryptic HTTP -1.
    {
      int schemeEnd = currentUrl.indexOf("://");
      String host = currentUrl.substring(schemeEnd >= 0 ? schemeEnd + 3 : 0);
      int slash = host.indexOf('/');
      if (slash > 0) host = host.substring(0, slash);
      int colon = host.indexOf(':');
      if (colon > 0) host = host.substring(0, colon);
      IPAddress resolved;
      if (host.length() && WiFi.hostByName(host.c_str(), resolved) != 1) {
        status = "DNS failed for " + host + " [" + netDiag() + "]";
        LOG("[remote] %s\n", status.c_str());
        return false;
      }
      LOG("[remote] %s -> %s\n", host.c_str(), resolved.toString().c_str());
    }
    WiFiClientSecure cs;
    // NOTE: no CA verification (setInsecure). The device has no system clock/DST
    // root store for full chain validation without NTP + bundled roots, so a
    // LAN MITM could serve a well-formed-but-wrong blocklist. Mitigations:
    // commitNewBlocklist() rejects bad magic/size and empty lists, and the
    // live list is kept on any failure. For high assurance, upload
    // blocklist.bin manually via the dashboard instead of remote pull.
    cs.setInsecure();
    cs.setHandshakeTimeout(30);  // default is 120 s - don't stall DNS that long
    WiFiClient cl;
    HTTPClient http;
    http.setTimeout(60000);  // 700 KB over slow WiFi + LittleFS writes needs >25 s
    http.setConnectTimeout(15000);  // fail fast instead of stalling DNS on a dead peer
    http.setReuse(false);    // free the socket immediately (redirect + .sig hops)
    http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
    http.collectHeaders(headerKeys, 1);
    http.setUserAgent(fwUserAgent());

    bool https = currentUrl.startsWith("https");
    // Two attempts per hop: the first TLS handshake often fails
    // transiently (weak RSSI, Fastly RST, low-heap handshake alloc), while
    // the second one on a warm radio succeeds. http.begin/end cycles on the
    // same client object are supported, so just re-run it after a pause.
    int code = -1;
    char tlsErr[96] = {0};
    int tlsCode = 0;
    for (int attempt = 0; attempt < 2; attempt++) {
      if (attempt > 0) {
        cs.stop(); cl.stop();
        delay(1500);
        LOG("[remote] hop %d retry (%s)\n", hop, netDiag().c_str());
      }
      if (!(https ? http.begin(cs, currentUrl) : http.begin(cl, currentUrl))) {
        http.end();
        if (attempt == 0) continue;  // retry once before giving up
        status = "begin failed [" + netDiag() + "]"; return false;
      }
      code = http.GET();
      if (code >= 0) break;
      if (https) tlsCode = cs.lastError(tlsErr, sizeof(tlsErr));
      LOG("[remote] hop %d attempt %d failed: HTTP %s%s%s [%s] (heap %u)\n",
          hop, attempt, httpErrStr(code).c_str(),
          tlsCode ? " tls: " : "", tlsCode ? tlsErr : "",
          netDiag().c_str(), (unsigned)ESP.getFreeHeap());
      http.end();
    }
    if (code < 0) {
      String detail = "HTTP " + httpErrStr(code);
      if (tlsCode && tlsErr[0]) detail += " tls:" + String(tlsErr);
      detail += " [" + netDiag() + "]";
      status = detail;
      LOG("[remote] %s\n", status.c_str());
      return false;
    }
    if (code == HTTP_CODE_MOVED_PERMANENTLY || code == HTTP_CODE_FOUND ||
        code == HTTP_CODE_SEE_OTHER || code == HTTP_CODE_TEMPORARY_REDIRECT || code == 308) {
      String loc = http.header("Location");
      http.end();
      if (!loc.length()) {
        status = "redirect with no Location";
        LOG("[remote] %s\n", status.c_str());
        return false;
      }
      currentUrl = resolveRedirect(currentUrl, loc);
      LOG("[remote] redirect -> %s\n", currentUrl.c_str());
      continue;
    }

    if (code != HTTP_CODE_OK) {
      http.end();
      String hint;
      if (code == 404 && currentUrl.indexOf("raw.githubusercontent.com") >= 0)
        hint = " (raw.githubusercontent.com only serves git files, not release assets)";
      status = "HTTP " + httpErrStr(code) + hint + " [" + netDiag() + "]";
      LOG("[remote] %s\n", status.c_str());
      return false;
    }

    // Staging files were already cleared by requestBlocklistUpdate() ->
    // beginBlocklistSwap() on loopTask before this task was spawned.
    File f = LittleFS.open("/blocklist.new", "w");
    if (!f) { http.end(); status = "fs open failed"; return false; }
    // Stream the body ourselves when the length is known (identity encoding -
    // what GitHub Pages / release assets serve): http.writeToStream() would
    // hold the task for the whole multi-MB download. Chunked/unknown-length
    // bodies fall back to writeToStream (rare for static file hosts).
    int written;
    if (http.getSize() > 0) {
      written = 0;
      WiFiClient& rs = http.getStream();
      int remaining = http.getSize();
      progTotal = (uint32_t)remaining;
      progBytes = 0;
      static uint8_t wb[2048];
      while (remaining > 0 && http.connected() && rs.connected()) {
        size_t avail = rs.available();
        if (!avail) { delay(1); continue; }
        int want = avail > sizeof(wb) ? (int)sizeof(wb) : (int)avail;
        if (want > remaining) want = remaining;
        int n = rs.read(wb, want);
        if (n <= 0) break;
        if (f.write(wb, n) != (size_t)n) { written = -1; break; }
        written += n; remaining -= n;
        progBytes = (uint32_t)written;
      }
      if (remaining > 0) written = -1;
    } else {
      written = http.writeToStream(&f);
    }
    f.close();
    // Best-effort companion signature. The .sig lives next to the ORIGINAL
    // URL (e.g. .../releases/latest/download/blocklist.bin.sig, which itself
    // 302s to a signed release-assets URL) - NOT next to the final redirected
    // bin URL, which already carries ?sp=r&sig=...&jwt=... query params that
    // would be corrupted by a naive + ".sig". Follow redirects for the .sig
    // too; absent on servers that don't publish one (requireSigned decides).
    String binUrl = currentUrl;
    http.end();
    if (written < 0) {
      status = "stream write failed (" + String(written) + ")";
      LOG("[remote] %s\n", status.c_str());
      LittleFS.remove("/blocklist.new");
      return false;
    }
    {
      // Candidates in order: signature next to the user-entered URL, then
      // next to the final bin URL (covers direct links that already went
      // through a redirect, e.g. a versioned /releases/download/vX/ URL).
      String candidates[2] = { sigUrlFor(requestedUrl), sigUrlFor(binUrl) };
      for (int ci = 0; ci < 2; ci++) {
        if (ci == 1 && candidates[1] == candidates[0]) break;  // same URL, don't refetch
        String sigUrl = candidates[ci];
        LOG("[remote] sig try %s\n", sigUrl.c_str());
        for (int shop = 0; shop < 5; shop++) {
          WiFiClientSecure cs2;
          cs2.setInsecure();  // same trust model as above; ECDSA verify is the real gate
          cs2.setHandshakeTimeout(20);
          WiFiClient cl2;
          HTTPClient sigHttp;
          sigHttp.setTimeout(30000);
          sigHttp.setConnectTimeout(15000);
          sigHttp.setReuse(false);
          sigHttp.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
          sigHttp.collectHeaders(headerKeys, 1);
          sigHttp.setUserAgent(fwUserAgent());
          bool isHttps = sigUrl.startsWith("https");
          if (!(isHttps ? sigHttp.begin(cs2, sigUrl) : sigHttp.begin(cl2, sigUrl))) break;
          int scode = sigHttp.GET();
          if (scode == HTTP_CODE_MOVED_PERMANENTLY || scode == HTTP_CODE_FOUND ||
              scode == HTTP_CODE_SEE_OTHER || scode == HTTP_CODE_TEMPORARY_REDIRECT || scode == 308) {
            String sloc = sigHttp.header("Location");
            sigHttp.end();
            if (!sloc.length()) break;
            sigUrl = resolveRedirect(sigUrl, sloc);
            continue;
          }
          if (scode == HTTP_CODE_OK) {
            File sf = LittleFS.open("/blocklist.new.sig", "w");
            if (sf) {
              sigHttp.writeToStream(&sf);
              sf.close();
              File chk = LittleFS.open("/blocklist.new.sig", "r");
              size_t csz = chk ? chk.size() : 0;
              if (chk) chk.close();
              if (csz == 0)
                LittleFS.remove("/blocklist.new.sig");
              else
                LOG("[remote] got sig (%u bytes)\n", (unsigned)csz);
            }
          }
          sigHttp.end();
          break;  // non-redirect response: stop following this candidate
        }
        if (LittleFS.exists("/blocklist.new.sig")) break;  // got one, stop
      }
    }
    // Staging complete - hand off to loopTask: finishBlocklistUpdate() runs
    // commitNewBlocklist() there once it sees blDlDone, keeping every
    // blocklist/bloom mutation on the DNS task's thread.
    status = "download complete";
    LOG("[remote] %s (%lu bytes)\n", status.c_str(), (unsigned long)progBytes);
    return true;
  }

  status = "too many redirects";
  LOG("[remote] %s\n", status.c_str());
  return false;
}

// blfetch task entry: network download only. Never touches blocklist/bloom
// state - that all stays on loopTask (see finishBlocklistUpdate).
static void blFetchTask(void*) {
  String msg;
  bool ok = fetchBlocklistNet(blDlUrl, msg, blDlBytes, blDlTotal);
  blDlMsg = msg;
  blDlOk = ok;
  blDlDone = true;
  vTaskDelete(nullptr);
}

// loopTask side of the async update: validates URL/wifi, drops the live list
// (staging then needs ~1x file size, not ~2x - a failed fetch leaves no list
// but the empty-list auto-update retries every 60 s and self-heals), then
// spawns the download task. Returns immediately; the HTTP handler responds
// "downloading..." instead of blocking for minutes.
static bool requestBlocklistUpdate(const String& url) {
  if (blUpdateBusy) { updateStatus = "update already in progress"; return false; }
  String u = url.length() ? url : updateUrl;
  normalizeUpdateUrl(u);
  if (isLoopbackUpdateUrl(u)) {
    updateStatus = "rejected: update URL points at this device (" + u + ") - use the GitHub Pages or releases URL [" + netDiag() + "]";
    LOG("[remote] %s\n", updateStatus.c_str());
    return false;
  }
  if (WiFi.status() != WL_CONNECTED) {
    updateStatus = "wifi not connected [" + netDiag() + "]";
    LOG("[remote] %s\n", updateStatus.c_str());
    return false;
  }
  if (isRawReleaseUrl(u)) {
    updateStatus = "raw.githubusercontent.com can't serve release assets (HTTP 404) - use "
                   "the GitHub Pages blocklist URL or a release-asset download URL "
                   "[" + netDiag() + "]";
    LOG("[remote] %s\n", updateStatus.c_str());
    return false;
  }
  beginBlocklistSwap();  // live list gone -> numHashes=0, bloom freed, ~1x staging
  blDlUrl = u;
  blDlMsg = ""; blDlOk = false; blDlDone = false; blDlUpload = false;
  blDlBytes = 0; blDlTotal = 0;
  blUpdateBusy = true;
  updateStatus = "downloading blocklist...";
  // 16 KB stack: TLS + HTTPClient + String churn need more than the Arduino
  // default task stack. Pinned to core 0 (WiFi side); loopTask stays on 1.
  if (xTaskCreatePinnedToCore(blFetchTask, "blfetch", 16384, nullptr, 1, nullptr, 0) != pdPASS) {
    blUpdateBusy = false;
    updateStatus = "update task create failed";
    LOGN("[remote] task create failed");
    return false;
  }
  LOG("[remote] update started: %s\n", u.c_str());
  return true;
}

// loopTask side of the handoff: runs the (WDT-fed) commit or cleans up the
// staging files. Called from loop() when blDlDone is set.
static void finishBlocklistUpdate() {
  blDlDone = false;
  if (blDlOk) {
    updateStatus = "verifying blocklist...";
    bool ok = commitNewBlocklist();
    updateStatus = ok ? swapStatus : ("rejected: " + swapStatus);
    LOG("[%s] %s\n", blDlUpload ? "upload" : "remote", updateStatus.c_str());
  } else {
    LittleFS.remove("/blocklist.new");
    LittleFS.remove("/blocklist.new.sig");
    updateStatus = "failed: " + blDlMsg;
    LOG("[%s] %s\n", blDlUpload ? "upload" : "remote", updateStatus.c_str());
  }
  blUpdateBusy = false;
}

// ---- raw blocklist upload (bypasses WebServer's byte-at-a-time parser) ----
// The multipart parser reads the body ONE BYTE PER CALL inside a single
// handleClient(): an 8.75 MB list takes >100 s with loop() fully blocked,
// so the browser times out ("lost connection") and a >30 s socket stall in
// its delay(2) busy-wait trips the task watchdog (reboot). This task runs a
// tiny HTTP server that read()s 4 KB chunks instead - WiFi-speed, seconds
// not minutes - while blUpdateBusy keeps loopTask off LittleFS. The
// dashboard POSTs the .bin to /bin and an optional .sig to /sig; commit
// reuses finishBlocklistUpdate() unchanged.
static const uint16_t BLUP_PORT = 8081;

static void blUpRespond(WiFiClient& c, int code, const char* text) {
  String r = "HTTP/1.1 " + String(code) + " " +
             (code == 200 ? "OK" : code == 204 ? "No Content" : "Error") +
             "\r\nAccess-Control-Allow-Origin: *\r\n" +
             "Access-Control-Allow-Headers: X-CSRF-Token, Content-Type\r\n" +
             "Access-Control-Allow-Methods: POST, OPTIONS\r\n" +
             "Content-Type: text/plain\r\n" +
             "Content-Length: " + String(strlen(text)) +
             "\r\nConnection: close\r\n\r\n" + text;
  c.print(r);
}

static void blUpTask(void*) {
  WiFiServer srv(BLUP_PORT);
  srv.begin();
  String tok = authToken;  // snapshot: password changes are gated while busy
  File bin, sig;
  bool gotBin = false, gotSig = false, failed = false;
  String msg = "no upload received";
  uint32_t t0 = millis(), lastActivity = t0;
  static uint8_t rb[4096];
  while (millis() - t0 < 180000UL) {  // 3 min hard cap, then give up
    WiFiClient c = srv.available();
    if (!c) {
      // Done once the .bin is staged and the optional .sig had its window.
      if (gotBin && (gotSig || (uint32_t)(millis() - lastActivity) > 8000)) break;
      delay(5);
      continue;
    }
    lastActivity = millis();
    // Request line + headers (small; char-wise is fine here).
    String head;
    uint32_t ht0 = millis();
    while ((uint32_t)(millis() - ht0) < 10000UL) {
      if (c.available()) {
        head += (char)c.read();
        if (head.endsWith("\r\n\r\n") || head.length() > 2048) break;
      } else if (!c.connected()) break;
      else delay(1);
    }
    if (!head.length() || !c.connected()) { c.stop(); continue; }
    LOGN("[upload] request: ");
    LOG(head.substring(0, head.indexOf('\r')).c_str());
    LOGN("\n");
    if (head.startsWith("OPTIONS")) { blUpRespond(c, 204, ""); c.stop(); continue; }
    bool isSig = head.indexOf("/sig") >= 0;
    long clen = 0;
    int ci = head.indexOf("Content-Length:");
    if (ci >= 0) clen = head.substring(ci + 15).toInt();
    bool authOk = head.indexOf("X-CSRF-Token: " + tok) >= 0 ||
                  head.indexOf("x-csrf-token: " + tok) >= 0 ||
                  head.indexOf("?t=" + tok) >= 0;
    if (!authOk) { blUpRespond(c, 403, "bad token"); c.stop(); continue; }
    File& dst = isSig ? sig : bin;
    dst = LittleFS.open(isSig ? "/blocklist.new.sig" : "/blocklist.new", "w");
    if (!dst) { blUpRespond(c, 500, "fs open failed"); c.stop(); continue; }
    if (!isSig && clen > 0) blDlTotal = (uint32_t)clen;
    long left = clen > 0 ? clen : -1;
    uint32_t stall = 0;
    bool ioFail = false;
    while (c.connected() && left != 0) {
      int avail = c.available();
      if (!avail) {
        if (++stall > 15000) { ioFail = true; break; }  // ~30 s silent socket
        delay(2);
        continue;
      }
      stall = 0;
      int want = avail > (int)sizeof(rb) ? (int)sizeof(rb) : avail;
      if (left > 0 && want > left) want = (int)left;
      int n = c.read(rb, want);
      if (n <= 0) continue;
      if (dst.write(rb, n) != (size_t)n) { ioFail = true; break; }
      if (left > 0) left -= n;
      blDlBytes += (uint32_t)n;
      lastActivity = millis();
    }
    dst.close();
    c.stop();
    if (ioFail || (clen > 0 && left != 0)) {
      msg = "upload interrupted";
      failed = true;
      break;
    }
    if (isSig) gotSig = true; else gotBin = true;
    blUpRespond(c, 200, isSig ? "sig ok" : "bin ok");
    if (gotBin && gotSig) break;
  }
  if (!gotBin) {
    LittleFS.remove("/blocklist.new");
    LittleFS.remove("/blocklist.new.sig");
    msg = "no .bin received (3 min timeout)";
  } else if (failed) {
    LittleFS.remove("/blocklist.new");
    LittleFS.remove("/blocklist.new.sig");
  } else {
    msg = gotSig ? "upload complete (with sig)" : "upload complete";
  }
  blDlOk = gotBin && !failed;
  blDlMsg = msg;
  blDlDone = true;
  srv.end();
  vTaskDelete(nullptr);
}

// loopTask side: drop the live list (~1x staging), then the task owns
// /blocklist.new* until finishBlocklistUpdate() commits.
static bool requestBlocklistUpload() {
  if (blUpdateBusy) { updateStatus = "update already in progress"; return false; }
  if (WiFi.status() != WL_CONNECTED) {
    updateStatus = "wifi not connected [" + netDiag() + "]";
    LOG("[upload] %s\n", updateStatus.c_str());
    return false;
  }
  beginBlocklistSwap();
  blDlUrl = "";
  blDlMsg = ""; blDlOk = false; blDlDone = false; blDlUpload = true;
  blDlBytes = 0; blDlTotal = 0;
  blUpdateBusy = true;
  updateStatus = "waiting for blocklist upload on port 8081...";
  if (xTaskCreatePinnedToCore(blUpTask, "blup", 10240, nullptr, 1, nullptr, 0) != pdPASS) {
    blUpdateBusy = false;
    updateStatus = "upload task create failed";
    LOGN("[upload] task create failed");
    return false;
  }
  LOG("[upload] raw upload server started on :%u\n", (unsigned)BLUP_PORT);
  return true;
}


// ---- firmware OTA ----// ---- firmware OTA ----
static void handleFwUpdateDone() {
#ifdef SINGLE_APP
  web.send(400, "text/plain", "firmware OTA unavailable in this single-app build (no rollback slot) - flash over USB: esptool.py write_flash or the web flasher");
  return;
#endif
  bool ok = !Update.hasError();
  String msg = ok ? "ok, rebooting" : ("firmware update failed (error " + String(Update.getError()) + ")");
  web.send(ok ? 200 : 500, "text/plain", msg);
  if (ok) { delay(300); ESP.restart(); }
}
static void handleFwUpload() {
  esp_task_wdt_reset();  // per-chunk feed - same starvation issue as blocklist upload
  HTTPUpload& u = web.upload();
  // Upload endpoints previously had NO CSRF check (Basic Auth alone does not
  // stop CSRF: the browser attaches cached credentials to a cross-origin form
  // post). The token now travels in the X-CSRF-Token header, which a
  // cross-origin page cannot set without a passing CORS preflight.
  if (!checkAuth()) { if (u.status == UPLOAD_FILE_START) requireAuth(); return; }
  if (!checkToken()) { if (u.status == UPLOAD_FILE_START) web.send(403, "text/plain", "bad token"); return; }
#ifdef SINGLE_APP
  // Single-app layout has no OTA app slot: Update would overwrite the running
  // image with no rollback. Refuse early instead of bricking the device.
  if (u.status == UPLOAD_FILE_START) {
    LOGN("[fw-ota] refused: single-app build - flash firmware over USB (esptool / web flasher)");
    web.send(400, "text/plain", "firmware OTA unavailable in this single-app build (no rollback slot) - flash over USB: esptool.py write_flash or the web flasher");
  }
  return;
#endif
  if (u.status == UPLOAD_FILE_START) {
    LOG("[fw-ota] %s\n", u.filename.c_str());
    if (!Update.begin(UPDATE_SIZE_UNKNOWN)) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_WRITE) {
    if (Update.write(u.buf, u.currentSize) != u.currentSize) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_END) {
    if (Update.end(true)) LOG("[fw-ota] %u bytes OK\n", u.totalSize);
    else Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_ABORTED) {
    Update.abort(); LOGN("[fw-ota] aborted");
  }
}

// ---- client aliases (persistent device names) ----
static void handleAlias() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  IPAddress ip;
  if (!ip.fromString(web.arg("ip"))) { web.send(400, "text/plain", "bad ip"); return; }
  uint32_t ipraw = (uint32_t)ip;
  // Resolve the client's MAC from the live table when possible so the alias
  // binds to the durable identity; fall back to the IP when unknown.
  uint8_t mac[6]; bool haveMac = false;
  for (int i = 0; i < numClients; i++) {
    if (clients[i].ip == ipraw && !qolMacIsZero(clients[i].mac)) {
      memcpy(mac, clients[i].mac, 6); haveMac = true; break;
    }
  }
  if (web.hasArg("del")) {
    bool removed = aliasRemoveForClient(ipraw, haveMac ? mac : nullptr);
    web.send(removed ? 200 : 404, "text/plain", removed ? "removed" : "no alias for that client");
    return;
  }
  String name = web.arg("name"); name.trim();
  if (!aliasNameOk(name)) {
    web.send(400, "text/plain", "name: 1-32 printable characters, no leading/trailing space");
    return;
  }
  String key;
  if (haveMac) key = "mac:" + macStr(mac);
  else key = "ip:" + ip.toString();
  if (!aliasSet(key, name)) {
    web.send(507, "text/plain", "alias table full (64 entries) - remove unused names first");
    return;
  }
  web.send(200, "text/plain", "ok");
}

// ---- configuration backup / restore ----
// JSON format, versioned. Secrets (WiFi password, dashboard credentials)
// are deliberately NOT exported - they must be re-entered after restore.
static const char* BACKUP_PATH_TMP = "/backup.tmp";
static const size_t RESTORE_MAX_BYTES = 98304;  // 96 KB upload cap

static void handleBackupCfg() {
  if (!checkAuth()) { requireAuth(); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  File f = LittleFS.open(BACKUP_PATH_TMP, "w");
  if (!f) { web.send(500, "text/plain", "cannot create backup file (filesystem error)"); return; }
  JsonDocument doc;
  doc["format"] = "s3adblock-backup";
  doc["formatVersion"] = 1;
  doc["device"] = "esp32-s3-n16r8";
  doc["firmware"] = FIRMWARE_VERSION;
  doc["secretsExcluded"] = "wifi-password,dashboard-credentials";
  JsonObject cfg = doc["config"].to<JsonObject>();
  if (upstreamMode == UP_BUILTIN) cfg["upstream"] = "builtin";
  else if (upstreamMode == UP_ROUTER) cfg["upstream"] = "router";
  else if (upstreamMode == UP_PRESET && upstreamPreset < NUM_DNS_PRESETS)
    cfg["upstream"] = DNS_PRESETS[upstreamPreset].key;
  else cfg["upstream"] = upstreamSaved.toString().c_str();
  cfg["txpower"] = txPowerSetting.c_str();
  cfg["wifips"] = wifiPsSetting.c_str();
  cfg["dhcp"] = dhcpEnabled;
  JsonObject sip = cfg["staticIp"].to<JsonObject>();
  sip["on"] = staticIpOn;
  if (staticIpOn) {
    sip["ip"] = staticIp.toString().c_str();
    sip["gw"] = staticGw.toString().c_str();
    sip["mask"] = staticMask.toString().c_str();
    sip["dns"] = staticDns.toString().c_str();
  }
  cfg["updateUrl"] = updateUrl.c_str();
  cfg["updateIntervalH"] = (int)updateIntervalH;
  cfg["sigRequired"] = requireSigned;
  cfg["tzoff"] = (int)tzOffsetMin;
  JsonObject rb = cfg["reboot"].to<JsonObject>();
  rb["mode"] = rbMode == 1 ? "daily" : rbMode == 2 ? "weekly" : "off";
  rb["day"] = rbDay;
  rb["time"] = rbTimeStr().c_str();
  JsonArray cust = cfg["custom"].to<JsonArray>();
  for (int i = 0; i < numCustom; i++) cust.add(customDom[i].c_str());
  JsonArray alw = cfg["allow"].to<JsonArray>();
  for (int i = 0; i < numAllow; i++) alw.add(allowDom[i].c_str());
  JsonArray ban = cfg["banned"].to<JsonArray>();
  for (int i = 0; i < numBanned; i++) { IPAddress ip(bannedIP[i]); ban.add(ip.toString().c_str()); }
  JsonArray al = cfg["aliases"].to<JsonArray>();
  for (int i = 0; i < aliasesCount(); i++) {
    String key, name;
    if (!aliasGet(i, key, name)) continue;
    JsonObject o = al.add<JsonObject>();
    if (key.startsWith("mac:")) o["mac"] = key.substring(4).c_str();
    else o["ip"] = key.substring(3).c_str();
    o["name"] = name.c_str();
  }
  JsonArray rw = cfg["rewrites"].to<JsonArray>();
  const uint32_t rwNow = millis();
  for (int i = 0; i < numRewrites; i++) {
    RewriteEntry& e = rewrites[i];
    if (!e.pending && !rewriteEntryActive(e, rwNow)) continue;
    JsonObject o = rw.add<JsonObject>();
    o["domain"] = e.wildcard ? "*." + String(e.domain) : String(e.domain);
    o["target"] = e.target;
    o["expires"] = e.expiresUnix;
  }
  serializeJson(doc, f);
  f.close();
  File in = LittleFS.open(BACKUP_PATH_TMP, "r");
  if (!in) { web.send(500, "text/plain", "cannot read backup file"); return; }
  web.sendHeader("Content-Disposition", "attachment; filename=s3adblock-backup.json");
  web.streamFile(in, "application/json");
  in.close();
  LittleFS.remove(BACKUP_PATH_TMP);
}

// Restore upload state (multipart, like the blocklist/firmware uploads).
static bool rstGotFile = false;
static bool rstWriteErr = false;
static bool rstBlocked = false;  // refused: remote blocklist fetch owns LittleFS
static bool rstTooBig = false;
static size_t rstBytes = 0;
static File rstFile;
static void handleRestoreUpload() {
  HTTPUpload& u = web.upload();
  if (!checkAuth()) { if (u.status == UPLOAD_FILE_START) requireAuth(); return; }
  if (!checkToken()) { if (u.status == UPLOAD_FILE_START) web.send(403, "text/plain", "bad token"); return; }
  switch (u.status) {
    case UPLOAD_FILE_START:
      rstGotFile = false; rstWriteErr = false; rstTooBig = false; rstBytes = 0;
      rstBlocked = false;
      if (rstFile) rstFile.close();
      if (blUpdateBusy) {
        // Restore rewrites every config file on LittleFS - the blfetch task
        // owns the filesystem while it stages /blocklist.new.
        rstBlocked = true;
        LOGN("[restore] rejected: remote blocklist update in progress");
      } else {
        rstFile = LittleFS.open("/restore.tmp", "w");
        if (!rstFile) { rstWriteErr = true; }
      }
      break;
    case UPLOAD_FILE_WRITE:
      if (rstTooBig) break;  // already over cap - drain but don't store
      if (rstBytes + u.currentSize > RESTORE_MAX_BYTES) { rstTooBig = true; break; }
      if (rstFile && rstFile.write(u.buf, u.currentSize) != u.currentSize) rstWriteErr = true;
      else rstBytes += u.currentSize;
      break;
    case UPLOAD_FILE_END:
      if (rstFile) rstFile.close();
      rstGotFile = !rstBlocked;  // blocked uploads staged nothing
      break;
    case UPLOAD_FILE_ABORTED:
      if (rstFile) rstFile.close();
      LittleFS.remove("/restore.tmp");
      rstGotFile = false;
      rstBlocked = false;
      break;
  }
}

// Stage content into path's ".tmp" file only - the caller renames all
// staging files into place together so a mid-restore failure leaves the
// live config untouched. Returns false on open failure.
static bool cfgWriteTmp(const char* path, const String& content) {
  String tmp = String(path) + ".tmp";
  File f = LittleFS.open(tmp, "w");
  if (!f) return false;
  if (content.length()) f.print(content);
  f.close();
  return true;
}

static void handleRestoreDone() {
  auto fail = [](int code, const String& msg) {
    LittleFS.remove("/restore.tmp");
    web.send(code, "text/plain", msg);
  };
  if (rstBlocked) {
    rstBlocked = false;
    web.send(409, "text/plain", "rejected: remote blocklist update in progress - try again when it finishes");
    return;
  }
  if (!rstGotFile) { fail(400, "no backup file uploaded"); return; }
  if (rstTooBig) { fail(413, "backup too large (max 96 KB)"); return; }
  if (rstWriteErr) { fail(500, "filesystem write failed - existing config kept"); return; }

  File f = LittleFS.open("/restore.tmp", "r");
  if (!f) { fail(400, "cannot read uploaded backup"); return; }
  JsonDocument doc;
  DeserializationError jerr = deserializeJson(doc, (Stream&)f);
  f.close();
  if (jerr) { fail(400, "invalid JSON backup file"); return; }

  // ---- validate envelope ----
  if (!doc["format"].is<const char*>() || String(doc["format"].as<const char*>()) != "s3adblock-backup") {
    fail(400, "not an S3 AdBlock backup file"); return;
  }
  if (!doc["formatVersion"].is<int>()) { fail(400, "backup missing formatVersion"); return; }
  int fv = doc["formatVersion"].as<int>();
  if (fv > 1) { fail(400, "unsupported backup version " + String(fv) + " (this firmware reads version 1)"); return; }
  if (fv < 1) { fail(400, "unsupported backup version " + String(fv)); return; }
  if (doc["device"].is<const char*>() &&
      String(doc["device"].as<const char*>()) != "esp32-s3-n16r8") {
    fail(400, "backup is for a different device model"); return;
  }
  if (!doc["config"].is<JsonObject>()) { fail(400, "backup has no config section"); return; }
  JsonObject cfg = doc["config"];

  // ---- validate + stage every file's new content ----
  // Missing fields keep the current value; present fields are fully
  // validated BEFORE anything is written.
  String upContent; bool upRemove = false;
  {
    UpstreamMode m = upstreamMode; IPAddress ip = upstreamSaved; int p = upstreamPreset;
    if (cfg["upstream"].is<const char*>()) {
      String u = cfg["upstream"].as<const char*>(); u.trim();
      int pi = dnsPresetFind(u);
      if (u == "builtin") { m = UP_BUILTIN; }
      else if (u == "router") { m = UP_ROUTER; }
      else if (pi >= 0) { m = UP_PRESET; p = pi; }
      else {
        IPAddress v;
        if (!qolParseIpv4(u.c_str(), nullptr)) { fail(400, "invalid upstream DNS value"); return; }
        v.fromString(u);
        m = UP_CUSTOM; ip = v;
      }
    }
    if (m == UP_BUILTIN) upRemove = true;
    else if (m == UP_ROUTER) upContent = "router\n";
    else if (m == UP_PRESET && p < NUM_DNS_PRESETS) upContent = String(DNS_PRESETS[p].key) + "\n";
    else upContent = ip.toString() + "\n";
  }
  auto cfgStr = [&](const char* key, const String& cur, size_t maxLen, String& out, const char* what) -> bool {
    if (!cfg[key].is<const char*>()) { out = cur; return true; }
    String v = cfg[key].as<const char*>(); v.trim();
    if (v.length() > maxLen) { fail(400, String("backup field '") + what + "' too long"); return false; }
    out = v; return true;
  };
  String txp, ps, url;
  if (!cfgStr("txpower", txPowerSetting, 8, txp, "txpower")) return;
  bool txpOk = false;
  for (int i = 0; i < NUM_TX_POWER_OPTS; i++) if (txp == TX_POWER_TABLE[i].label) txpOk = true;
  if (!txpOk) { fail(400, "invalid txpower value in backup"); return; }
  if (!cfgStr("wifips", wifiPsSetting, 8, ps, "wifips")) return;
  if (ps != "min" && ps != "none") { fail(400, "invalid wifips value in backup"); return; }
  if (!cfgStr("updateUrl", updateUrl, 256, url, "updateUrl")) return;
  normalizeUpdateUrl(url);
  if (isLoopbackUpdateUrl(url)) { fail(400, "backup update URL points at this device"); return; }
  if (!url.length()) url = DEFAULT_UPDATE_URL;
  long iv = updateIntervalH;
  if (cfg["updateIntervalH"].is<int>()) {
    iv = cfg["updateIntervalH"].as<long>();
    if (!validUpdateIntervalH(iv)) { fail(400, "updateIntervalH must be 1, 6, 12 or 24"); return; }
  } else if (cfg["updateIntervalH"].is<const char*>()) {
    iv = atol(cfg["updateIntervalH"].as<const char*>());
    if (!validUpdateIntervalH(iv)) { fail(400, "updateIntervalH must be 1, 6, 12 or 24"); return; }
  }
  bool dhcp = dhcpEnabled, sigreq = requireSigned;
  if (cfg["dhcp"].is<bool>()) dhcp = cfg["dhcp"].as<bool>();
  else if (cfg["dhcp"].is<int>()) dhcp = cfg["dhcp"].as<int>() != 0;
  if (cfg["sigRequired"].is<bool>()) sigreq = cfg["sigRequired"].as<bool>();
  else if (cfg["sigRequired"].is<int>()) sigreq = cfg["sigRequired"].as<int>() != 0;
  long rstTz = tzOffsetMin;
  if (cfg["tzoff"].is<int>()) {
    rstTz = cfg["tzoff"].as<long>();
    if (rstTz < -720 || rstTz > 840) { fail(400, "tzoff out of range (-720..840)"); return; }
  } else if (cfg["tzoff"].is<const char*>()) {
    rstTz = atol(cfg["tzoff"].as<const char*>());
    if (rstTz < -720 || rstTz > 840) { fail(400, "tzoff out of range (-720..840)"); return; }
  }
  // scheduled reboot (absent -> keep current)
  int rstRbMode = rbMode, rstRbDay = rbDay, rstRbMin = rbMin;
  if (cfg["reboot"].is<JsonObject>()) {
    JsonObject o = cfg["reboot"];
    String m = o["mode"].is<const char*>() ? o["mode"].as<const char*>() : "off";
    m.trim(); m.toLowerCase();
    rstRbMode = m == "daily" ? 1 : m == "weekly" ? 2 : 0;
    if (o["day"].is<int>()) {
      long d = o["day"].as<long>();
      rstRbDay = (d >= 0 && d <= 6) ? (int)d : 0;
    }
    if (o["time"].is<const char*>()) {
      String t = o["time"].as<const char*>(); t.trim();
      int h = -1, mi = -1;
      if (sscanf(t.c_str(), "%d:%d", &h, &mi) == 2 && h >= 0 && h < 24 && mi >= 0 && mi < 60)
        rstRbMin = h * 60 + mi;
    }
  }

  // static IP (absent -> keep current)
  bool rstHasStatic = false, rstStaticOn = false;
  IPAddress rstSip, rstSgw, rstSmk, rstSdns;
  if (cfg["staticIp"].is<JsonObject>()) {
    JsonObject o = cfg["staticIp"];
    rstHasStatic = true;
    rstStaticOn = o["on"].is<bool>() ? o["on"].as<bool>()
                  : o["on"].is<int>() ? o["on"].as<int>() != 0 : false;
    if (rstStaticOn) {
      auto ipField = [&](const char* k, IPAddress& out) -> bool {
        if (!o[k].is<const char*>()) return false;
        String s = o[k].as<const char*>(); s.trim();
        return out.fromString(s);
      };
      if (!ipField("ip", rstSip) || rstSip == IPAddress(0, 0, 0, 0) ||
          !ipField("gw", rstSgw) || rstSgw == IPAddress(0, 0, 0, 0) ||
          !ipField("mask", rstSmk) || rstSmk == IPAddress(0, 0, 0, 0)) {
        fail(400, "invalid staticIp fields in backup"); return;
      }
      rstSdns = rstSgw;
      if (o["dns"].is<const char*>()) {
        String s = o["dns"].as<const char*>(); s.trim();
        if (s.length()) { if (!rstSdns.fromString(s)) { fail(400, "invalid staticIp dns in backup"); return; } }
      }
    }
  }

  // custom domains (replace only when the section is present)
  static String rstCustom[MAX_CUSTOM]; int rstNumCustom = -1;  // -1 = keep current
  if (cfg["custom"].is<JsonArray>()) {
    JsonArray arr = cfg["custom"];
    if (arr.size() > MAX_CUSTOM) { fail(400, "too many custom domains in backup"); return; }
    rstNumCustom = 0;
    for (JsonVariant v : arr) {
      if (!v.is<const char*>()) { fail(400, "custom domain entry is not a string"); return; }
      String d = v.as<const char*>(); d.trim(); d.toLowerCase();
      if (d.startsWith("www.")) d = d.substring(4);
      if (!qolValidDomain(d.c_str(), QOL_DOMAIN_MAX)) { fail(400, "invalid domain in backup: " + d); return; }
      // reject duplicates within the backup itself
      for (int i = 0; i < rstNumCustom; i++) if (rstCustom[i] == d) { fail(400, "duplicate domain in backup: " + d); return; }
      rstCustom[rstNumCustom++] = d;
    }
  }
  // allowed (whitelist) domains
  static String rstAllow[MAX_CUSTOM]; int rstNumAllow = -1;
  if (cfg["allow"].is<JsonArray>()) {
    JsonArray arr = cfg["allow"];
    if (arr.size() > MAX_CUSTOM) { fail(400, "too many allowed domains in backup"); return; }
    rstNumAllow = 0;
    for (JsonVariant v : arr) {
      if (!v.is<const char*>()) { fail(400, "allowed domain entry is not a string"); return; }
      String d = v.as<const char*>(); d.trim(); d.toLowerCase();
      if (d.startsWith("www.")) d = d.substring(4);
      if (!qolValidDomain(d.c_str(), QOL_DOMAIN_MAX)) { fail(400, "invalid domain in backup: " + d); return; }
      for (int i = 0; i < rstNumAllow; i++) if (rstAllow[i] == d) { fail(400, "duplicate domain in backup: " + d); return; }
      rstAllow[rstNumAllow++] = d;
    }
  }
  // banned IPs
  static uint32_t rstBanned[MAX_BAN]; int rstNumBanned = -1;
  if (cfg["banned"].is<JsonArray>()) {
    JsonArray arr = cfg["banned"];
    if (arr.size() > MAX_BAN) { fail(400, "too many banned IPs in backup"); return; }
    rstNumBanned = 0;
    for (JsonVariant v : arr) {
      if (!v.is<const char*>()) { fail(400, "banned entry is not a string"); return; }
      String s = v.as<const char*>(); s.trim();
      uint32_t ip;
      if (!qolParseIpv4(s.c_str(), &ip)) { fail(400, "invalid banned IP in backup: " + s); return; }
      rstBanned[rstNumBanned++] = qolIpv4ToIpAddr(ip);
    }
  }
  // aliases
  static String rstAliasKey[ALIAS_MAX], rstAliasName[ALIAS_MAX]; int rstNumAlias = -1;
  if (cfg["aliases"].is<JsonArray>()) {
    JsonArray arr = cfg["aliases"];
    if (arr.size() > ALIAS_MAX) { fail(400, "too many aliases in backup"); return; }
    rstNumAlias = 0;
    for (JsonVariant v : arr) {
      if (!v.is<JsonObject>()) { fail(400, "alias entry is not an object"); return; }
      JsonObject o = v.as<JsonObject>();
      String name = o["name"].is<const char*>() ? String(o["name"].as<const char*>()) : String("");
      name.trim();
      if (!aliasNameOk(name)) { fail(400, "invalid alias name in backup"); return; }
      String key;
      if (o["mac"].is<const char*>()) {
        String m = o["mac"].as<const char*>(); m.trim(); m.toLowerCase();
        uint8_t mb[6];
        if (!qolParseMac(m.c_str(), mb)) { fail(400, "invalid alias MAC in backup"); return; }
        key = "mac:" + m;
      } else if (o["ip"].is<const char*>()) {
        String s = o["ip"].as<const char*>(); s.trim();
        uint32_t ip;
        if (!qolParseIpv4(s.c_str(), &ip)) { fail(400, "invalid alias IP in backup"); return; }
        key = "ip:" + s;
      } else { fail(400, "alias entry needs 'mac' or 'ip'"); return; }
      // duplicate keys in the backup itself are ambiguous -> reject
      for (int i = 0; i < rstNumAlias; i++) if (rstAliasKey[i] == key) { fail(400, "duplicate alias in backup"); return; }
      rstAliasKey[rstNumAlias] = key;
      rstAliasName[rstNumAlias] = name;
      rstNumAlias++;
    }
  }
  static RewriteEntry rstRewrites[MAX_REWRITES];
  int rstNumRewrites = -1;
  String rewritesContent;
  if (cfg["rewrites"].is<JsonArray>()) {
    JsonArray arr = cfg["rewrites"];
    if (arr.size() > MAX_REWRITES) { fail(400, "too many rewrites in backup"); return; }
    rstNumRewrites = 0;
    int64_t restoreUnixNow = (int64_t)time(nullptr);
    for (JsonVariant v : arr) {
      if (!v.is<JsonObject>()) { fail(400, "rewrite entry is not an object"); return; }
      JsonObject o = v.as<JsonObject>();
      if (!o["domain"].is<const char*>() || !o["target"].is<const char*>() ||
          !o["expires"].is<int64_t>()) { fail(400, "rewrite entry is missing domain, target, or expiry"); return; }
      RewriteEntry e = {};
      if (!rewriteNameValid(o["domain"].as<const char*>(), e.domain, sizeof(e.domain),
                            true, e.wildcard, e.domainLen) ||
          !rewriteParseTarget(o["target"].as<const char*>(), e.kind, e.target,
                              e.address, e.targetLen)) {
        fail(400, "invalid rewrite domain or target in backup"); return;
      }
      e.expiresUnix = o["expires"].as<int64_t>();
      if (e.expiresUnix < 0) { fail(400, "invalid rewrite expiry in backup"); return; }
      if (e.expiresUnix && restoreUnixNow > 1600000000) {
        if (e.expiresUnix <= restoreUnixNow) continue;
        if (e.expiresUnix - restoreUnixNow > 86460) {
          fail(400, "rewrite expiry is more than 24 hours away"); return;
        }
      }
      e.pending = true;
      for (int i = 0; i < rstNumRewrites; i++) {
        if (rewriteKeyEqual(rstRewrites[i], e.domain, e.wildcard)) {
          if ((rstRewrites[i].kind == RW_ALIAS) != (e.kind == RW_ALIAS) ||
              rstRewrites[i].kind == e.kind) {
            fail(400, "duplicate or conflicting rewrite in backup"); return;
          }
        }
      }
      rstRewrites[rstNumRewrites++] = e;
    }
    static RewriteEntry oldRewrites[MAX_REWRITES];
    int oldNumRewrites = numRewrites;
    memcpy(oldRewrites, rewrites, sizeof(rewrites));
    memcpy(rewrites, rstRewrites, sizeof(rewrites));
    numRewrites = rstNumRewrites;
    uint32_t nowMs = millis();
    for (int i = 0; i < numRewrites; i++) {
      rewrites[i].pending = false;
      rewrites[i].expiresMs = rewrites[i].expiresUnix ? nowMs + 86400000UL : 0;
    }
    bool cycle = false;
    for (int i = 0; i < numRewrites; i++)
      if (rewrites[i].kind == RW_ALIAS &&
          rewriteAliasWouldLoop(rewrites[i].domain, rewrites[i].wildcard, rewrites[i].target, nowMs))
        cycle = true;
    memcpy(rewrites, oldRewrites, sizeof(rewrites));
    numRewrites = oldNumRewrites;
    if (cycle) { fail(400, "alias loop in backup rewrites"); return; }
    for (int i = 0; i < rstNumRewrites; i++) {
      RewriteEntry& e = rstRewrites[i];
      if (e.wildcard) rewritesContent += "*.";
      rewritesContent += e.domain; rewritesContent += '\t';
      rewritesContent += e.target; rewritesContent += '\t';
      rewritesContent += String((long)e.expiresUnix); rewritesContent += '\n';
    }
  } else {
    for (int i = 0; i < numRewrites; i++) {
      RewriteEntry& e = rewrites[i];
      if (e.wildcard) rewritesContent += "*.";
      rewritesContent += e.domain; rewritesContent += '\t';
      rewritesContent += e.target; rewritesContent += '\t';
      rewritesContent += String((long)e.expiresUnix); rewritesContent += '\n';
    }
  }
  // ---- build file contents ----
  String customContent, allowContent, bannedContent, aliasContent, staticipContent;
  {
    int n = (rstNumCustom >= 0) ? rstNumCustom : numCustom;
    for (int i = 0; i < n; i++) {
      customContent += (rstNumCustom >= 0) ? rstCustom[i] : customDom[i];
      customContent += '\n';
    }
    int nw = (rstNumAllow >= 0) ? rstNumAllow : numAllow;
    for (int i = 0; i < nw; i++) {
      allowContent += (rstNumAllow >= 0) ? rstAllow[i] : allowDom[i];
      allowContent += '\n';
    }
    int nb = (rstNumBanned >= 0) ? rstNumBanned : numBanned;
    for (int i = 0; i < nb; i++) {
      uint32_t ip = (rstNumBanned >= 0) ? rstBanned[i] : bannedIP[i];
      IPAddress ipObj(ip);
      bannedContent += ipObj.toString(); bannedContent += '\n';
    }
    int na = (rstNumAlias >= 0) ? rstNumAlias : aliasesCount();
    for (int i = 0; i < na; i++) {
      String key, name;
      if (rstNumAlias >= 0) { key = rstAliasKey[i]; name = rstAliasName[i]; }
      else if (!aliasGet(i, key, name)) continue;
      // aliasGet returns "mac:.."/"ip:.." - same form the file stores.
      aliasContent += key; aliasContent += '\t'; aliasContent += name; aliasContent += '\n';
    }
    // static IP file - restore value when present, else reproduce current
    bool sOn = rstHasStatic ? rstStaticOn : staticIpOn;
    IPAddress sIp = rstHasStatic ? rstSip : staticIp;
    IPAddress sGw = rstHasStatic ? rstSgw : staticGw;
    IPAddress sMk = rstHasStatic ? rstSmk : staticMask;
    IPAddress sDn = rstHasStatic ? rstSdns : staticDns;
    staticipContent = String(sOn ? "1" : "0") + "\n" + sIp.toString() + "\n" +
      sGw.toString() + "\n" + sMk.toString() + "\n" + sDn.toString() + "\n";
  }

  // ---- phase 1: write every .tmp (nothing live touched yet) ----
  struct PendingWrite { const char* path; String content; bool remove; };
  PendingWrite writes[] = {
    {"/upstream.cfg", upContent, upRemove},
    {"/txpower.cfg", txp + "\n", false},
    {"/wifips.cfg",  ps  + "\n", false},
    {"/dhcp.cfg",    String(dhcp ? "1" : "0") + "\n", false},
    {"/update.cfg",  url + "\n" + String(iv) + "\n", false},
    {"/sigreq.cfg",  String(sigreq ? "1" : "0") + "\n", false},
    {"/custom.txt",  customContent, false},
    {"/allow.txt",   allowContent, false},
    {"/banned.txt",  bannedContent, false},
    {"/aliases.cfg", aliasContent, false},
    {"/staticip.cfg", staticipContent, false},
    {"/tz.cfg", String(rstTz) + "\n", false},
    {"/rb.cfg", String(rstRbMode) + " " + String(rstRbDay) + " " + String(rstRbMin) + " -1\n", false},
    {"/rewrites.cfg", rewritesContent, false},
  };
  const int nWrites = sizeof(writes) / sizeof(writes[0]);
  for (int i = 0; i < nWrites; i++) {
    if (writes[i].remove) continue;
    if (!cfgWriteTmp(writes[i].path, writes[i].content)) {
      for (int j = 0; j < nWrites; j++) LittleFS.remove(String(writes[j].path) + ".tmp");
      fail(500, "filesystem write failed - existing config kept"); return;
    }
  }
  // ---- phase 2: rename all into place ----
  for (int i = 0; i < nWrites; i++) {
    if (writes[i].remove) continue;
    if (!LittleFS.rename(String(writes[i].path) + ".tmp", writes[i].path)) {
      for (int j = 0; j < nWrites; j++) LittleFS.remove(String(writes[j].path) + ".tmp");
      fail(500, "filesystem rename failed - reboot to reload previous config"); return;
    }
  }
  if (upRemove) LittleFS.remove("/upstream.cfg");
  LittleFS.remove("/restore.tmp");
  rewriteLoad();

  LOGN("[restore] configuration restored - rebooting");
  web.send(200, "text/plain", "configuration restored - rebooting");
  delay(500);
  ESP.restart();
}

// ---- reboot / factory reset ----
static void handleDnsCacheFlush() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  cacheClear();   // blocklist lookup results
  memset(dedupBuf, 0, sizeof(dedupBuf)); dedupHead = 0;  // retry dedup window
  web.send(200, "text/plain", "dns caches flushed");
}
static void handleReboot() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  web.send(200, "text/plain", "rebooting");
  qdFlush();   // don't lose the last minute of query data on reboot
  delay(400);
  ESP.restart();
}
static void handleFactoryReset() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  if (web.arg("confirm") != "FACTORY RESET") {
    web.send(400, "text/plain", "confirmation required: send confirm=FACTORY RESET");
    return;
  }
  // Selective reset of known config files only. The blocklist, its
  // signature, OTA slots and partitions are never touched.
  static const char* const wipe[] = {
    "/wifi.cfg", "/auth.cfg", "/upstream.cfg", "/txpower.cfg", "/wifips.cfg",
    "/dhcp.cfg", "/update.cfg", "/sigreq.cfg", "/custom.txt", "/allow.txt",
    "/rewrites.cfg", "/rewrites.cfg.tmp",
    "/banned.txt", "/aliases.cfg", "/staticip.cfg", "/tz.cfg", "/rb.cfg", "/restore.tmp",
    "/backup.tmp",
    "/auth.cfg.tmp", "/aliases.cfg.tmp", "/blocklist.new", "/blocklist.new.sig",
    "/qd.dat", "/qd.tmp",
  };
  for (size_t i = 0; i < sizeof(wipe) / sizeof(wipe[0]); i++) LittleFS.remove(wipe[i]);
  LOGN("[factory] user configuration wiped - rebooting into setup portal");
  web.send(200, "text/plain", "factory reset done - rebooting into setup portal");
  delay(400);
  ESP.restart();
}

// ---- WiFi scan (SSID picker for the dashboard + captive portal) ----
// Raw esp_wifi async scan with a short per-channel dwell (~1-1.5 s total
// off-air). The S3 has a single 2.4 GHz radio: every scan hops all channels,
// so the setup AP can't beacon meanwhile - shorter scans mean shorter
// dropouts for portal clients. Completion is tracked via our own
// WIFI_EVENT_SCAN_DONE handler because Arduino's scanComplete() reports
// WIFI_SCAN_FAILED (not "running") for scans it didn't start itself.
static int wifiScanRetries = 0;
static volatile bool wifiScanDoneFlag = false;
static uint32_t wifiScanStartMs = 0;
static esp_event_handler_instance_t wifiScanDoneInst = NULL;

static void wifiScanDoneCb(void*, esp_event_base_t, int32_t id, void*) {
  if (id == WIFI_EVENT_SCAN_DONE) wifiScanDoneFlag = true;
}

static bool wifiScanStart() {
  if (!wifiScanDoneInst)
    esp_event_handler_instance_register(WIFI_EVENT, WIFI_EVENT_SCAN_DONE,
                                        wifiScanDoneCb, NULL, &wifiScanDoneInst);
  wifi_scan_config_t cfg = {};
  cfg.scan_type = WIFI_SCAN_TYPE_ACTIVE;
  cfg.scan_time.active.min = 60;
  cfg.scan_time.active.max = 120;
  esp_wifi_scan_stop();   // clear any stale scan before starting a new one
  WiFi.scanDelete();
  wifiScanDoneFlag = false;
  wifiScanStartMs = millis();
  return esp_wifi_scan_start(&cfg, false) == ESP_OK;
}

// Build the cached done-response from the completed scan results.
// Returns false when no scan results are available.
static bool wifiScanBuildJson() {
  int n = WiFi.scanComplete();
  if (n < 0) return false;
  // Sort indices by RSSI (strongest first), keep the top 24.
  int idx[24]; int cnt = n < 24 ? n : 24;
  for (int i = 0; i < cnt; i++) idx[i] = i;
  for (int i = 1; i < cnt; i++) {
    int v = idx[i], j = i - 1;
    while (j >= 0 && WiFi.RSSI(idx[j]) < WiFi.RSSI(v)) { idx[j + 1] = idx[j]; j--; }
    idx[j + 1] = v;
  }
  String cur = WiFi.SSID();
  wifiScanResult = "{\"state\":\"done\",\"networks\":[";
  bool firstNet = true;
  for (int i = 0; i < cnt; i++) {
    int k = idx[i];
    String ssid = WiFi.SSID(k);
    if (!ssid.length()) continue;   // hidden network - can't be picked anyway
    wifiScanResult += (firstNet ? "" : ",") + String("{\"ssid\":\"") + jesc(ssid) +
      "\",\"rssi\":" + WiFi.RSSI(k) +
      ",\"enc\":" + (int)WiFi.encryptionType(k) +
      ",\"ch\":" + WiFi.channel(k) +
      ",\"cur\":" + String(ssid == cur ? "true" : "false") + "}";
    firstNet = false;
  }
  wifiScanResult += "]}";
  return true;
}

static void wifiScanApi() {
  if (wifiScanState != 1 && (wifiScanState == 0 || web.hasArg("rescan"))) {
    wifiScanRetries = 0;
    wifiScanState = wifiScanStart() ? 1 : 3;
    wifiScanResult = "";
  }
  if (wifiScanState == 1) {
    if (wifiScanDoneFlag) {
      wifiScanState = wifiScanBuildJson() ? 2 : 3;
    } else if ((uint32_t)(millis() - wifiScanStartMs) > 6000) {
      // Scan never reported done - radio may be busy. Retry a few times
      // (each attempt is cheap) before surfacing an error to the UI.
      if (wifiScanRetries < 3) {
        wifiScanRetries++;
        if (!wifiScanStart()) wifiScanState = 3;
      } else {
        wifiScanState = 3;
      }
    }
    // otherwise still scanning - fall through to "scanning" reply
  }
  if (wifiScanState == 3) {
    wifiScanState = 0;
    web.send(200, "application/json", "{\"state\":\"error\"}");
    return;
  }
  web.send(200, "application/json",
           wifiScanState == 2 ? wifiScanResult : "{\"state\":\"scanning\"}");
}
static void handleWifiScan() {
  if (!checkAuth()) { requireAuth(); return; }
  if (web.method() != HTTP_GET) { web.send(405, "text/plain", "use GET"); return; }
  wifiScanApi();
}

// ---- firmware update availability check (GitHub releases API) ----
static void handleFwCheck() {
  if (!checkAuth()) { requireAuth(); return; }
  if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
  if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
  if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
  auto done = [&](const String& state, const String& msg) {
    fwCheckState = state; fwCheckMsg = msg; fwCheckMs = millis();
    web.send(200, "text/plain", msg);
  };
  if (WiFi.status() != WL_CONNECTED) { done("error", "WiFi not connected - cannot check for updates"); return; }
  WiFiClientSecure cs;
  cs.setInsecure();  // same trust model as the blocklist fetcher; version tag only
  cs.setHandshakeTimeout(15);
  HTTPClient http;
  http.setTimeout(20000);
  http.setConnectTimeout(10000);
  http.setUserAgent(fwUserAgent());
  if (!http.begin(cs, FW_RELEASE_API)) { done("error", "could not start HTTPS request"); return; }
  int code = http.GET();
  if (code == HTTP_CODE_NOT_FOUND) {
    http.end();
    done("error", "no releases found for this project yet");
    return;
  }
  if (code != HTTP_CODE_OK) {
    http.end();
    done("error", "update check failed: HTTP " + String(code));
    return;
  }
  String body = http.getString();
  http.end();
  JsonDocument doc;
  if (deserializeJson(doc, body.c_str())) { done("error", "update check failed: unreadable release info"); return; }
  const char* tag = doc["tag_name"] | "";
  if (!strlen(tag)) { done("error", "release info has no version tag"); return; }
  fwLatestTag = tag;
  int cmp = qolVersionCompare(FIRMWARE_VERSION, tag);
  if (cmp < 0) done("available", "update available: " + fwLatestTag);
  else if (cmp > 0) done("current", "installed firmware is newer than latest release (" + fwLatestTag + ")");
  else done("current", "firmware is up to date (" + fwLatestTag + ")");
}

// ---- WiFi config (WiFiManager captive portal) ----
// Strip only line terminators - SSIDs and WPA passphrases may legally
// contain leading/trailing spaces, and trim() would corrupt them on reboot.
static String stripEol(String s) {
  while (s.length() && (s[s.length() - 1] == '\r' || s[s.length() - 1] == '\n'))
    s.remove(s.length() - 1);
  return s;
}
static bool loadWifiCfg(String& ssid, String& pass) {
  File f = LittleFS.open("/wifi.cfg", "r");
  if (!f) return false;
  ssid = stripEol(f.readStringUntil('\n'));
  pass = stripEol(f.readStringUntil('\n'));
  f.close();
  return ssid.length() > 0;
}
static void saveWifiCfg(const String& ssid, const String& pass) {
  File f = LittleFS.open("/wifi.cfg", "w");
  if (!f) return;
  f.println(ssid); f.println(pass); f.close();
}

// quickMs > 0: single attempt with that timeout, no TX-power fallback -
// used at boot so a dead WiFi config reaches the setup portal in ~10 s
// instead of ~35 s. Runtime reconnects keep the full robust path.
static bool connectWiFi(uint32_t quickMs = 0) {
  String ssid, pass;
  bool hasCfg = loadWifiCfg(ssid, pass);

  // Try saved config first, then secrets.h
  const char* trySsid = nullptr;
  const char* tryPass = nullptr;
  if (hasCfg) { trySsid = ssid.c_str(); tryPass = pass.c_str(); }
  else if (String(WIFI_SSID) != "YOUR_WIFI_SSID") { trySsid = WIFI_SSID; tryPass = WIFI_PASS; }

  if (!trySsid) return false;

  // Full clean (re)associate: leftover state from a stale association is
  // what produces the "CCMP replay detected" storm + endless connect-failed
  // loops after the AP reboots or rekeys. Disconnect first, then begin.
  WiFi.persistent(false);
  WiFi.setAutoReconnect(true);
  WiFi.setHostname("s3adblock");
  WiFi.disconnect(false, true);
  delay(100);
  WiFi.mode(WIFI_STA);
  applyStaticIpCfg();
  applyWifiPs(wifiPsSetting);
  // LOW-rate / long-range modes off: keep normal rates so ACKs get through.
  WiFi.begin(trySsid, tryPass);
  applyTxPower(txPowerSetting);
  // setSleep can be reset by begin() on some cores - re-apply after.
  applyWifiPs(wifiPsSetting);
  LOG("WiFi: connecting to %s (ps:%s tx:%s)", trySsid,
      wifiPsSetting.c_str(), txPowerSetting.c_str());
  uint32_t t0 = millis();
  uint32_t firstMs = quickMs ? quickMs : 15000;
  while (WiFi.status() != WL_CONNECTED && (millis() - t0) < firstMs) {
    delay(300); Serial.print(".");
  }
  if (WiFi.status() == WL_CONNECTED && WiFi.localIP() != IPAddress(0, 0, 0, 0)) {
    applyTxPower(txPowerSetting);
    applyWifiPs(wifiPsSetting);
    LOG("\nWiFi up: %s rssi:%d\n",
        WiFi.localIP().toString().c_str(), WiFi.RSSI());
    if (WiFi.RSSI() < -70 && (txPowerSetting == "2" || txPowerSetting == "5")) {
      LOGN("[wifi] WARNING: weak signal with low TX power - raise TX power "
           "(/settxpower 11..15) or set power-save to none (/setwifips)");
    }
    return true;
  }
  if (quickMs) {
    LOGN("\nWiFi quick-connect failed - heading to setup portal");
    WiFi.disconnect(false);
    return false;
  }
  // Some boards (cheap clones, marginal USB supplies) only associate at
  // reduced TX power: if the configured power didn't connect, retry once at
  // 8.5 dBm before giving up.
  LOGN("\nWiFi connect failed - retrying once at 8.5 dBm");
  WiFi.disconnect(false, true);
  delay(200);
  WiFi.mode(WIFI_STA);
  applyStaticIpCfg();
  WiFi.setTxPower(WIFI_POWER_8_5dBm);
  WiFi.begin(trySsid, tryPass);
  t0 = millis();
  while (WiFi.status() != WL_CONNECTED && (millis() - t0) < 20000) {
    delay(300); Serial.print(".");
  }
  if (WiFi.status() == WL_CONNECTED && WiFi.localIP() != IPAddress(0, 0, 0, 0)) {
    LOG("\nWiFi up (8.5dBm fallback): %s rssi:%d\n",
        WiFi.localIP().toString().c_str(), WiFi.RSSI());
    applyWifiPs(wifiPsSetting);
    return true;
  }
  LOGN("\nWiFi connect failed");
  WiFi.disconnect(false);
  return false;
}

// Re-bind everything that depends on the STA interface after a
// disconnect/reconnect: UDP sockets go deaf and mDNS stops answering when
// the interface drops, even after WL_CONNECTED returns.
static bool mdnsRunning = false;
static void rebindNetServices() {
  dnsServer.stop();
  upstream.stop();
  tcpUpstream.stop();
  if (dhcpEnabled) dhcpSock.stop();
  if (tcpDnsClient) tcpDnsClient.stop();
  dnsServer.begin(DNS_PORT);
  upstream.begin(0);
  tcpUpstream.begin(0);
  tcpDnsServer.begin();
  if (dhcpEnabled) {
    initDhcpPool();
    dhcpSock.begin(DHCP_PORT);
  }
  if (mdnsRunning) {
    MDNS.end();
    mdnsRunning = false;
  }
  if (MDNS.begin("s3adblock")) {
    MDNS.addService("http", "tcp", 80);
    mdnsRunning = true;
  }
}

// ---- captive portal ----
static WiFiUDP captiveDns;

static void handleCaptiveDns() {
  int sz = captiveDns.parsePacket();
  if (sz <= 0) return;
  IPAddress cip = captiveDns.remoteIP();
  uint16_t cport = captiveDns.remotePort();
  int qlen = captiveDns.read(dnsBuf, sizeof(dnsBuf));
  if (qlen < 13) return;
  // Respond to all A queries with 192.168.4.1
  dnsBuf[2] = 0x81; dnsBuf[3] = 0x80;
  dnsBuf[6] = 0; dnsBuf[7] = 1;
  dnsBuf[8] = 0; dnsBuf[9] = 0; dnsBuf[10] = 0; dnsBuf[11] = 0;
  char domain[256]; uint16_t qtype; int qend;
  parseQuery(dnsBuf, qlen, domain, &qtype, &qend);
  if (qtype == 1) {
    uint8_t ans[] = {0xC0,0x0C, 0,1, 0,1, 0,0,0,60, 0,4, 192,168,4,1};
    memcpy(dnsBuf + qend, ans, sizeof(ans));
    captiveDns.beginPacket(cip, cport);
    captiveDns.write(dnsBuf, qend + sizeof(ans));
    captiveDns.endPacket();
  } else if (qtype == 28) {
    // AAAA: portal is IPv4-only - send NODATA (NOERROR, no answers) so
    // clients fail over to IPv4 immediately instead of timing out.
    captiveDns.beginPacket(cip, cport);
    captiveDns.write(dnsBuf, qend);
    captiveDns.endPacket();
  }
}

static String portalPage() {
  // Saved-network recovery UI: prefill the last SSID; if the device already
  // tried the saved password and it failed, say so and point at the field.
  String hintHtml;
  if (portalSsidHint.length()) {
    hintHtml = "<input type=hidden id=savedhint value='" + htmlEscape(portalSsidHint) + "'>";
    if (portalAutoTried)
      hintHtml += "<div class=hint style='margin:8px 0;color:#d29922'>Saved password for <b>" +
                  htmlEscape(portalSsidHint) + "</b> didn't work - enter the current Wi-Fi password.</div>";
  }
  String html =
    "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
    "<meta name=color-scheme content='light dark'>"
    "<title>S3 AdBlock setup</title><style>"
    "*{box-sizing:border-box}"
    ":root{color-scheme:light;--page:#f6f6f4;--surface:#fcfcfb;--raised:#f0efec;--line:#e1e0d9;--axis:#c3c2b7;--ink:#0b0b0b;--ink2:#52514e;--muted:#76746e;--accent:#256abf;--accent-ink:#fff;--good:#0ca30c;--bad:#b42323;--sel:#e8f0fb}"
    "@media(prefers-color-scheme:dark){:root{color-scheme:dark;--page:#0d0d0d;--surface:#1a1a19;--raised:#242423;--line:#2c2c2a;--axis:#4a4a46;--ink:#f0efec;--ink2:#c3c2b7;--muted:#9a988f;--accent:#3987e5;--accent-ink:#06121f;--good:#3fc23f;--bad:#f07070;--sel:#13202f}}"
    "body{font:16px/1.45 system-ui,-apple-system,'Segoe UI',sans-serif;margin:0;background:var(--page);color:var(--ink)}"
    ".wrap{padding:28px 16px 40px;max-width:480px;margin:auto}"
    ".brand{display:flex;align-items:center;gap:8px;margin-bottom:18px}"
    ".brand svg{color:var(--good)}"
    "h1{margin:0;font-size:22px;font-weight:650}h1 span{color:var(--accent)}"
    ".card{background:var(--surface);border:1px solid var(--line);border-radius:12px;padding:6px 16px 16px}"
    "label{display:block;color:var(--ink2);font-size:14px;margin:14px 0 6px}"
    "input,select{width:100%;min-height:48px;padding:10px 12px;border-radius:10px;border:1px solid var(--axis);background:var(--surface);color:var(--ink);font:inherit}"
    "input:focus-visible,button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}"
    ".pwwrap{position:relative;display:block}.pwwrap input{padding-right:42px}"
    ".pweye{position:absolute;right:6px;top:50%;transform:translateY(-50%);width:auto;min-height:0;padding:6px;margin:0;background:none;border:none;color:var(--muted);cursor:pointer;display:flex;align-items:center}"
    ".pweye:hover{color:var(--ink);background:none}"
    "button{width:100%;min-height:50px;padding:11px;margin-top:12px;border-radius:10px;border:0;background:var(--accent);color:var(--accent-ink);font:inherit;font-weight:650;cursor:pointer}"
    "button.primary{background:var(--accent);color:var(--accent-ink)}"
    "table{width:100%;border-collapse:collapse;font-size:13px}td{padding:8px;border-bottom:1px solid var(--line)}tbody tr:hover td{background:var(--sel)}tbody tr{cursor:pointer}"
    ".mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}.dim{color:var(--muted)}"
    ".tag{background:var(--raised);border:1px solid var(--line);border-radius:99px;padding:1px 8px;font-size:11px;color:var(--ink2);margin-left:6px}"
    ".hint{color:var(--muted);font-size:13px}"
    "#scanres{max-height:280px;overflow-y:auto}"
    ".gearbtn{margin-left:auto;min-height:0;width:42px;padding:8px;background:var(--raised);border:1px solid var(--line);color:var(--ink2);border-radius:10px;flex:none}"
    ".gearbtn:hover{color:var(--ink)}"
    "#setDlg{position:fixed;inset:0;background:rgba(0,0,0,.45);display:none;place-items:center;padding:16px;z-index:9}"
    "#setDlg.open{display:grid}"
    "#setDlg .card{width:min(100%,360px)}"
    "#setDlg .row{display:flex;gap:8px;margin-top:14px}"
    "#setDlg .row button{width:auto;min-height:44px;padding:9px 18px}"
    "#setDlg .ghost{background:var(--raised);color:var(--ink);border:1px solid var(--line)}"
    "#setMsg{font-size:13px;color:var(--muted);margin:8px 0 0;min-height:1em}"
    "</style></head><body><div class=wrap>"
    "<div class=brand><svg width=22 height=22 viewBox='0 0 24 24' aria-hidden=true><path fill=currentColor d='M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Zm-1.2 13.6L7.4 12.2l1.4-1.4 2 2 4.4-4.4 1.4 1.4-5.8 5.8Z'/></svg><h1>S3 <span>AdBlock</span> setup</h1>"
    "<button id=gear class=gearbtn type=button aria-label='Radio settings' title='Radio settings' onclick='openSet()'><svg viewBox='0 0 24 24' width='18' height='18' fill='none' stroke='currentColor' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'><circle cx='12' cy='12' r='3'/><path d='M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z'/></svg></button></div>"
    "<div class=card>"
    "<p class=hint style='margin-top:0'>Pick your network and enter its password. The device restarts and joins it.</p>"
    "<div class=hint id=scanmsg style='margin:6px 0'></div>"
    "<div id=scanres style='display:none;margin:6px 0'></div>"
    "<form method=POST action=/save-wifi>"
    "<label>Wi-Fi name - tap a network above, or type it (hidden networks)</label>"
    "<input name=s2 id=stype placeholder='Wi-Fi name (SSID)'>"
    "<label>Password</label>"
    "<span class=pwwrap><input name=p id=pw type=password placeholder='Wi-Fi password'>"
    "<button type=button class=pweye aria-label='Show password' onclick='pwEye(this)'></button></span>"
    "<button class=primary type=submit>Connect</button>"
    "</form>"
    "<button type=button id=scanbtn onclick='scanWifi(true)'>Scan Wi-Fi</button>"
    "</div></div>"
    // Radio settings popup: same TX-power choices as the dashboard's
    // Wi-Fi radio fieldset, persisted to /txpower.cfg and applied live.
    + ([&]() -> String {
        String opts;
        for (int i = 0; i < NUM_TX_POWER_OPTS; i++)
          opts += "<option value='" + String(TX_POWER_TABLE[i].label) + "'" +
                  (txPowerSetting == TX_POWER_TABLE[i].label ? " selected" : "") + ">" +
                  TX_POWER_TABLE[i].label + " dBm</option>";
        return String(
          "<div id=setDlg role=dialog aria-modal=true aria-labelledby=setT><div class=card>"
          "<h1 id=setT style='font-size:18px;margin-bottom:4px'>Radio settings</h1>"
          "<label for=txp>Transmit power</label>"
          "<select id=txp>" + opts + "</select>"
          "<p class=hint>Lower power draws less current and runs cooler but shortens range - 2 dBm is the minimum. Applies to this setup network now and to your Wi-Fi after setup.</p>"
          "<div id=setMsg></div>"
          "<div class=row><button class=primary type=button onclick='saveRadio()'>Save</button>"
          "<button class=ghost type=button onclick='closeSet()'>Cancel</button></div>"
          "</div></div>");
      })() +
    hintHtml +
    "<script>"
    "const EYE_OPEN='<svg viewBox=\"0 0 24 24\" width=\"16\" height=\"16\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/></svg>';"
    "const EYE_SHUT='<svg viewBox=\"0 0 24 24\" width=\"16\" height=\"16\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24\"/><line x1=\"1\" y1=\"1\" x2=\"23\" y2=\"23\"/></svg>';"
    "function pwEye(b){const i=b.parentNode.querySelector('input');i.type=i.type==='password'?'text':'password';b.innerHTML=i.type==='password'?EYE_OPEN:EYE_SHUT;b.setAttribute('aria-label',i.type==='password'?'Show password':'Hide password')}"
    "document.querySelectorAll('.pweye').forEach(b=>b.innerHTML=EYE_OPEN);"
    "let scanPoll=null,scanNets=[];"
    "async function scanWifi(force){"
    " scanmsg.textContent='starting scan…';"
    " try{"
    "  let r=await fetch('/wifiscan'+(force?'?rescan=1':''));let s=await r.json();"
    "  if(s.state==='done'){showScan(s);return}"
    "  if(s.state==='error'){scanmsg.textContent='scan failed - try again';return}"
    "  scanmsg.textContent='scanning… (takes a few seconds)';"
    "  clearInterval(scanPoll);let tries=0;"
    "  scanPoll=setInterval(async()=>{"
    "   if(++tries>40){clearInterval(scanPoll);scanmsg.textContent='scan timed out - try again';return}"
    "   try{let r2=await fetch('/wifiscan');let s2=await r2.json();"
    "    if(s2.state==='done'){clearInterval(scanPoll);showScan(s2)}"
    "    else if(s2.state==='error'){clearInterval(scanPoll);scanmsg.textContent='scan failed - try again'}}"
    "   catch(e){}"
    "  },1500);"
    " }catch(e){scanmsg.textContent='scan request failed'}}"
    "function showScan(s){"
    " scanNets=(s.networks||[]).filter(n=>n.ssid);"
    " scanbtn.textContent='Refresh';"
    " scanmsg.textContent=scanNets.length?('found '+scanNets.length+' network'+(scanNets.length>1?'s':'')+' - tap a name to use it'):'no named networks found';"
    " scanres.style.display='block';"
    " scanres.innerHTML='<table><tbody>'+scanNets.map((n,i)=>"
    "  `<tr onclick=\"pickSsid(${i})\"><td>${n.ssid.replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]))}${n.cur?' <span class=tag>current</span>':''}</td><td class=mono>${n.rssi} dBm</td><td class=dim>ch ${n.ch}</td><td class=dim>${n.enc?'secured':'open'}</td></tr>`).join('')+'</tbody></table>'"
    "}"
    "function pickSsid(i){stype.value=scanNets[i].ssid;pw.focus();scanmsg.textContent='selected: '+scanNets[i].ssid;"
    " document.querySelectorAll('#scanres tr').forEach((tr,j)=>{tr.style.outline=j===i?'1px solid #3fb950':'none'});}"
    "var sh=document.getElementById('savedhint');if(sh&&sh.value){stype.value=sh.value;pw.focus();}"
    "scanWifi(false);"
    "function openSet(){setDlg.classList.add('open')}"
    "function closeSet(){setDlg.classList.remove('open')}"
    "setDlg.onclick=e=>{if(e.target===setDlg)closeSet()};"
    "document.addEventListener('keydown',e=>{if(e.key==='Escape')closeSet()});"
    "async function saveRadio(){setMsg.textContent='saving…';"
    " try{let r=await fetch('/settxpower',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'p='+encodeURIComponent(txp.value)});"
    "  let s=await r.json();setMsg.textContent=s.ok?('saved - '+s.txpower+' dBm'):('failed: '+(s.err||'bad value'))}"
    " catch(e){setMsg.textContent='save failed'}}"
    "</script></body></html>";
  return html;
}

static void runCaptivePortal() {
  // Any portal entry (boot failure, sustained outage, BOOT-button reset)
  // means the saved link didn't work - clear only the static IP so the
  // next join uses DHCP; all other settings stay untouched.
  resetStaticIpToDhcp();
  // connectWiFi() enables auto-reconnect; left on, the STA keeps hammering
  // the dead network in the background and steals the single radio from the
  // setup AP - the SSID then never reliably beacons.
  WiFi.setAutoReconnect(false);
  // Resolve the saved SSID for the portal hint. The boot-time
  // connectWiFi(10 s) already tried these credentials - that IS the
  // "try the previously connected WiFi" step - so reaching the portal
  // means they failed and the page should ask for the password.
  String tmpSsid, tmpPass;
  bool configured = loadWifiCfg(tmpSsid, tmpPass);
  const char* savedSsid = nullptr;
  if (configured) savedSsid = tmpSsid.c_str();
  else if (String(WIFI_SSID) != "YOUR_WIFI_SSID") savedSsid = WIFI_SSID;
  portalSsidHint = savedSsid ? String(savedSsid) : "";
  portalAutoTried = (savedSsid != nullptr);
  // AP+STA immediately - no blocking pre-scan or credential retry here:
  // the page's first /wifiscan runs the fast raw scan async (~1-2 s)
  // while the AP is already serving, so the SSID appears ~instantly.
  WiFi.mode(WIFI_AP_STA);
  bool apOk = WiFi.softAP("S3AdBlock-Setup");
  // Phone is next to the device; low TX avoids the SuperMini antenna quirk.
  WiFi.setTxPower(WIFI_POWER_8_5dBm);
  LOGN("\n[captive] AP: S3AdBlock-Setup - connect and open http://192.168.4.1");
  LOG("[setup] softAP %s, ap ip %s, sta status %d\n",
      apOk ? "UP" : "FAILED", WiFi.softAPIP().toString().c_str(), (int)WiFi.status());
  captiveDns.begin(53);
  auto portalRedirect = []() { web.sendHeader("Location", "http://192.168.4.1/", true); web.send(302, "text/plain", ""); };
  web.on("/generate_204", []() { web.send(204); });  // Android
  web.on("/connecttest.txt", portalRedirect);        // Windows
  web.on("/redirect", portalRedirect);               // Windows
  web.on("/ncsi.txt", portalRedirect);               // Windows
  web.on("/hotspot-detect.html", portalRedirect);    // iOS / macOS
  web.on("/library/test/success.html", portalRedirect);  // iOS
  web.on("/", []() { web.send(200, "text/html", portalPage()); });
  web.onNotFound([]() { web.send(200, "text/html", portalPage()); });
  web.on("/wifiscan", HTTP_GET, wifiScanApi);
  // Portal radio settings: no auth (the portal is already open by design);
  // applies live to the radio and persists to /txpower.cfg.
  web.on("/settxpower", HTTP_POST, []() {
    String p = web.arg("p"); p.trim();
    if (!applyTxPower(p)) {
      web.send(400, "application/json", "{\"ok\":false,\"err\":\"invalid power\"}");
      return;
    }
    saveTxPowerCfg();
    web.send(200, "application/json", "{\"ok\":true,\"txpower\":\"" + txPowerSetting + "\"}");
  });
  web.on("/save-wifi", HTTP_POST, []() {
    String ssid = web.arg("s2"); ssid.trim();  // typed name wins
    if (!ssid.length()) ssid = web.arg("s");   // otherwise the picked one
    String pass = web.arg("p");
    // Back-compat with the old static portal form (ssid/pass fields).
    if (!ssid.length()) ssid = web.arg("ssid");
    if (!pass.length()) pass = web.arg("pass");
    if (ssid.length() == 0) { web.send(400, "text/html", "<h1>Missing SSID</h1>"); return; }
    saveWifiCfg(ssid, pass);
    web.send(200, "text/html", "<h1>Saved! Rebooting...</h1><p>Joining <b>" + htmlEscape(ssid) +
             "</b> - reconnect your phone to your Wi-Fi, then find the box at <b>s3adblock.local</b></p>");
    delay(1500);
    ESP.restart();
  });
  web.begin();

  uint32_t portalT0 = millis();
  uint32_t lastBeat = 0;
  while (true) {
    web.handleClient();
    handleCaptiveDns();
    if (WiFi.softAPgetStationNum() > 0) portalT0 = millis();  // someone is setting it up
    // A configured device that merely failed to join (router rebooting)
    // must not get stuck here: reboot and retry WiFi after 3 min idle.
    if (configured && (millis() - portalT0) > 180000UL) {
      LOGN("[setup] retrying WiFi");
      ESP.restart();
    }
    if (millis() - lastBeat >= 15000) {   // heartbeat: proves the portal loop is alive
      lastBeat = millis();
      LOG("[setup] portal alive - ap clients:%d sta:%d\n",
          WiFi.softAPgetStationNum(), (int)WiFi.status());
    }
    delay(2);
  }
}

// ---- DHCP config persistence ----
// /dhcp.cfg: line 1 "1"/"0" (enabled, legacy-compatible), then
// "pool=lo,hi" and one "r=mac=ip" line per static reservation.
static void loadDhcpCfg() {
  File f = LittleFS.open("/dhcp.cfg", "r");
  if (!f) return;
  while (f.available()) {
    String line = f.readStringUntil('\n');
    line.trim();
    if (line == "1") dhcpEnabled = true;
    else if (line == "0") dhcpEnabled = false;
    else if (line.startsWith("pool=")) {
      unsigned lo = 0, hi = 0;
      if (sscanf(line.c_str() + 5, "%u,%u", &lo, &hi) == 2 &&
          lo >= 1 && lo <= 254 && hi >= 1 && hi <= 254 && lo <= hi) {
        dhcpPoolLo = lo; dhcpPoolHi = hi;
      }
    } else if (line.startsWith("r=") && numDhcpRes < MAX_DHCP_RES) {
      const char* p = line.c_str() + 2;
      const char* eq = strchr(p, '=');
      if (!eq) continue;
      String macS(p, eq - p), ipS(eq + 1);
      IPAddress ip;
      if (dhcpMacFromStr(macS, dhcpReserves[numDhcpRes].mac) && ip.fromString(ipS)) {
        dhcpReserves[numDhcpRes].ip = ipToBE(ip);
        numDhcpRes++;
      }
    }
  }
  f.close();
}
static void saveDhcpCfg() {
  File f = LittleFS.open("/dhcp.cfg", "w");
  if (!f) return;
  f.println(dhcpEnabled ? "1" : "0");
  f.printf("pool=%u,%u\n", dhcpPoolLo, dhcpPoolHi);
  for (int i = 0; i < numDhcpRes; i++) {
    char mb[18];
    snprintf(mb, sizeof(mb), "%02x:%02x:%02x:%02x:%02x:%02x",
             dhcpReserves[i].mac[0], dhcpReserves[i].mac[1], dhcpReserves[i].mac[2],
             dhcpReserves[i].mac[3], dhcpReserves[i].mac[4], dhcpReserves[i].mac[5]);
    IPAddress ip(dhcpReserves[i].ip >> 24, (dhcpReserves[i].ip >> 16) & 255,
                 (dhcpReserves[i].ip >> 8) & 255, dhcpReserves[i].ip & 255);
    f.printf("r=%s=%s\n", mb, ip.toString().c_str());
  }
  f.close();
}

// ---- static IP config persistence (/staticip.cfg) ----
// Line 1: "1"/"0"; then ip, gateway, netmask, dns (blank dns -> gateway).
static void loadStaticIpCfg() {
  File f = LittleFS.open("/staticip.cfg", "r");
  if (!f) return;
  String en = f.readStringUntil('\n'); en.trim();
  String ip = f.readStringUntil('\n'); ip.trim();
  String gw = f.readStringUntil('\n'); gw.trim();
  String mk = f.readStringUntil('\n'); mk.trim();
  String dn = f.readStringUntil('\n'); dn.trim();
  f.close();
  if (en != "1") { staticIpOn = false; return; }
  IPAddress a, b, c, d;
  if (!a.fromString(ip) || !b.fromString(gw) || !c.fromString(mk)) { staticIpOn = false; return; }
  staticIp = a; staticGw = b; staticMask = c;
  staticDns = (dn.length() && d.fromString(dn)) ? d : b;
  staticIpOn = true;
}
static void saveStaticIpCfg() {
  File f = LittleFS.open("/staticip.cfg", "w");
  if (!f) return;
  f.println(staticIpOn ? "1" : "0");
  f.println(staticIp.toString());
  f.println(staticGw.toString());
  f.println(staticMask.toString());
  f.println(staticDns.toString());
  f.close();
}
// Program the STA netif before WiFi.begin(). All-zero IPs make the core
// restart the DHCP client, i.e OFF == DHCP.
static void applyStaticIpCfg() {
  if (staticIpOn) {
    WiFi.config(staticIp, staticGw, staticMask, staticDns, IPAddress(0, 0, 0, 0));
  } else {
    // DHCP for the address, but pin DNS to the configured upstream resolver:
    // some gateways (e.g. Windows mobile hotspot) hand out a DNS proxy that
    // never answers, which would break the device's own lookups (fwcheck,
    // blocklist fetch, OTA) even though client DNS still works.
    IPAddress dns1 = (upstreamDns != IPAddress(0, 0, 0, 0)) ? upstreamDns : IPAddress(0, 0, 0, 0);
    WiFi.config(IPAddress(0, 0, 0, 0), IPAddress(0, 0, 0, 0), IPAddress(0, 0, 0, 0),
                dns1, IPAddress(0, 0, 0, 0));
  }
}
// Captive-portal entry means WiFi setup is needed; a stale static-IP config
// may be exactly why the join failed, so drop it and fall back to DHCP.
// Everything else (WiFi creds, auth, bans, aliases, ...) is left intact.
static void resetStaticIpToDhcp() {
  if (!staticIpOn && !LittleFS.exists("/staticip.cfg")) return;
  staticIpOn = false;
  LittleFS.remove("/staticip.cfg");
  applyStaticIpCfg();
  LOGN("[setup] static IP reset to DHCP for portal recovery");
}

// ---- setup / loop ----
void setup() {
  Serial.begin(115200);
  delay(300);
  LOGN("\n[s3-adblock] booting");

  // Blocklist commit/OTA legitimately stalls the loop for tens of seconds
  // (LittleFS scans, TLS fetch, multi-MB writes). The default 5 s task
  // watchdog would reboot mid-write and lose the upload - relax it to 30 s;
  // genuine hangs still trip it.
  //
  // IMPORTANT: subscribe via enableLoopWDT(), not a bare esp_task_wdt_add().
  // The Arduino loopTask wrapper only feeds the watchdog when the core's
  // loopTaskWDTEnabled flag is set - and only enableLoopWDT() sets it.
  // A bare add() leaves the task subscribed but never fed -> guaranteed
  // reboot one timeout after boot.
  esp_task_wdt_deinit();
  if (esp_task_wdt_init(30, true) == ESP_OK) {
    enableLoopWDT();
#if CONFIG_ESP_TASK_WDT_CHECK_IDLE_TASK_CPU0
    esp_task_wdt_add(xTaskGetIdleTaskHandleForCPU(0));
#endif
#if CONFIG_ESP_TASK_WDT_CHECK_IDLE_TASK_CPU1
    esp_task_wdt_add(xTaskGetIdleTaskHandleForCPU(1));
#endif
  }

  if (!LittleFS.begin(true)) LOGN("LittleFS FAILED");

  loadAuth();
  loadCustom();
  loadAllow();
  rewriteLoad();
  loadBanned();
  aliasesLoad();
  loadUpdateCfg();
  // A half-written /blocklist.new from an interrupted upload or fetch is
  // never loaded implicitly (only via the explicit commit path) - clean it.
  LittleFS.remove("/blocklist.new");
  LittleFS.remove("/blocklist.new.sig");
  loadDhcpCfg();
  loadStaticIpCfg();
  loadTzCfg();
  loadRbCfg();
  loadTxPowerCfg();
  loadWifiPsCfg();
  loadSigReq();
  upstreamLoad();
  // DNS query log buffer in PSRAM - cold data, keeps SRAM for the hot path.
  dnsLogBuf = (DnsLogEnt*)heap_caps_malloc(sizeof(DnsLogEnt) * DNS_LOG_CAP,
                                           MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!dnsLogBuf) LOGN("[dnslog] PSRAM alloc failed - query log disabled");
  else LOG("[dnslog] %d entries x %d B in PSRAM\n", DNS_LOG_CAP, (int)sizeof(DnsLogEnt));
  // Domain query stats table (allowed/blocked/failed per domain) - PSRAM.
  queryStatBuf = (BlockStatEnt*)heap_caps_malloc(sizeof(BlockStatEnt) * QUERYSTAT_CAP,
                                                 MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!queryStatBuf) LOGN("[querystats] PSRAM alloc failed - query stats disabled");
  else { memset(queryStatBuf, 0, sizeof(BlockStatEnt) * QUERYSTAT_CAP);
         LOG("[querystats] %d slots x %d B in PSRAM\n", QUERYSTAT_CAP, (int)sizeof(BlockStatEnt)); }
  // Per-client retained stats (aliases live separately) - PSRAM like the
  // other collected/retained tables; the table is tiny so getClient() stays
  // cheap even over the PSRAM bus.
  clients = (Dev*)heap_caps_malloc(sizeof(Dev) * MAX_CLIENTS,
                                   MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!clients) LOGN("[clients] PSRAM alloc failed - client stats disabled");
  qdLoad();   // restore query log + domain stats from the last snapshot
  reopenBlocklist();
  updateFsUsageCache();
  LOG("[cfg] custom:%d banned:%d txpower:%s wifips:%s upstream:%s\n", numCustom, numBanned, txPowerSetting.c_str(), wifiPsSetting.c_str(), upstreamDns.toString().c_str());
  if (isDefaultAuth()) LOGN("[cfg] dashboard login: admin / admin (DEFAULT - change it under Dashboard Login)");
  else LOGN("[cfg] dashboard login: user '" + authUser + "' (custom password; hold BOOT 5 s to reset to admin/admin)");

  // BOOT button = GPIO0 on the S3 DevKitC-1 style boards. GPIO0 is a
  // strapping pin: holding it while the chip comes out of reset puts the ROM
  // into download mode, so "hold at power-on" cannot work here. Instead the
  // loop() watches for a long press (BOOT_RESET_HOLD_MS) while running.
  // This boot-time check only catches a press that lands right after reset.
  pinMode(BOOT_PIN, INPUT_PULLUP);
  if (digitalRead(BOOT_PIN) == LOW) {
    delay(60);
    if (digitalRead(BOOT_PIN) == LOW) {
      LittleFS.remove("/wifi.cfg");
      resetAuthToDefaults();
      LOGN("[setup] BOOT held -> cleared saved WiFi, dashboard login reset to admin/admin");
    }
  }
  LOG("[mem] heap:%uk  psram:%s total:%uk free:%uk\n",
      (unsigned)(ESP.getFreeHeap() / 1024), psramFound() ? "yes" : "NO",
      (unsigned)(ESP.getPsramSize() / 1024), (unsigned)(ESP.getFreePsram() / 1024));

  // Log the driver-level disconnect reason so "connection lost after a
  // while" stops being a mystery (auth fail? AP took us down? beacon loss?).
  WiFi.onEvent([](WiFiEvent_t event) {
    if (event == ARDUINO_EVENT_WIFI_STA_DISCONNECTED) {
      LOGN("[wifi] disconnected (beacon loss / AP deauth / rekey - will retry)");
    }
  });

  if (!connectWiFi(10000)) {   // ~10 s then captive portal
    runCaptivePortal();  // blocks forever (reboots on save)
    return;
  }
  upstreamApply();  // DHCP is up now (matters for "router" mode)
  sntpApply();      // start the clock for DNS-log dates
  LOG("[dns] upstream: %s (%s)\n", upstreamDns.toString().c_str(), upstreamSource);

  if (MDNS.begin("s3adblock")) {
    MDNS.addService("http", "tcp", 80);
    mdnsRunning = true;
    LOGN("dashboard: http://s3adblock.local");
  }

  dnsServer.begin(DNS_PORT);
  upstream.begin(0);
  tcpUpstream.begin(0);
  tcpDnsServer.begin();
  web.collectHeaders(COLLECTED_HEADERS, sizeof(COLLECTED_HEADERS) / sizeof(char*));
  web.on("/", handleRoot);
  web.on("/stats.json", handleStats);
  web.on("/api/stats", handleStats);
  web.on("/api/login", HTTP_POST, []() {
    if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
    if (!checkAuth() || web.arg("user") != authUser || !verifyPassword(web.arg("pass"))) {
      if (web.header("Authorization").length() && authBrakeTripped()) {
        web.sendHeader("Retry-After", "30");
        web.send(429, "text/plain", "too many failed attempts - retry later");
      } else {
        web.send(401, "text/plain", "invalid username or password");
      }
      return;
    }
    // Issue a session cookie so refreshes stay logged in without the JS
    // holding the password. RAM-only: dies on reboot, logout, or password change.
    uint32_t a = esp_random(), b = esp_random();
    char t[17];
    snprintf(t, sizeof(t), "%08x%08x", (unsigned)a, (unsigned)b);
    authSession = String(t);
    web.sendHeader("Set-Cookie", "ab_sess=" + authSession + "; Path=/; SameSite=Strict; HttpOnly");
    web.send(200, "text/plain", "ok");
  });
  web.on("/api/logout", HTTP_POST, []() {
    if (!checkAuth()) { web.send(401, "text/plain", "auth required"); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
    authSession = "";
    web.sendHeader("Set-Cookie", "ab_sess=; Path=/; Max-Age=0; SameSite=Strict; HttpOnly");
    web.send(200, "text/plain", "logged out");
  });
  web.on("/api/config", HTTP_GET, []() {
    if (!checkAuth()) { requireAuth(); return; }
    String mode = upstreamMode == UP_ROUTER ? "router" :
                  upstreamMode == UP_CUSTOM ? "custom" :
                  upstreamMode == UP_PRESET && upstreamPreset < NUM_DNS_PRESETS
                    ? DNS_PRESETS[upstreamPreset].key : "cf";
    String rbm = rbMode == 1 ? "daily" : rbMode == 2 ? "weekly" : "off";
    String j = "{\"dns_mode\":\"" + mode + "\",\"dns_ip\":\"" +
               upstreamSaved.toString() + "\",\"txpower\":\"" + txPowerSetting +
               "\",\"wifips\":\"" + wifiPsSetting +
               "\",\"rb_mode\":\"" + rbm + "\",\"rb_day\":\"" + rbDay +
               "\",\"rb_time\":\"" + rbTimeStr() + "\"}";
    web.send(200, "application/json", j);
  });
  web.on("/api/config", HTTP_POST, []() {
    if (!checkAuth()) { requireAuth(); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
    if (web.method() != HTTP_POST) { web.send(405, "text/plain", "use POST"); return; }
    bool hasDns = web.hasArg("dns_mode");
    UpstreamMode requestedMode = upstreamMode;
    IPAddress requestedIp = upstreamSaved;
    int presetIdx = -1;
    if (hasDns) {
      String mode = web.arg("dns_mode");
      if (mode == "router") requestedMode = UP_ROUTER;
      else if (mode == "custom") {
        if (!requestedIp.fromString(web.arg("dns_ip")) || !usableResolver(requestedIp) || requestedIp == WiFi.localIP()) {
          web.send(400, "text/plain", "custom resolver must be a usable, non-local IPv4 address");
          return;
        }
        requestedMode = UP_CUSTOM;
      } else if (mode == "builtin") requestedMode = UP_BUILTIN;
      else {
        presetIdx = dnsPresetFind(mode);
        if (presetIdx < 0) {
          web.send(400, "text/plain", "invalid DNS mode");
          return;
        }
        requestedMode = UP_PRESET;
      }
    }
    bool hasTx = web.hasArg("txpower");
    String power = hasTx ? web.arg("txpower") : "";
    if (hasTx) {
      bool validPower = false;
      for (int i = 0; i < NUM_TX_POWER_OPTS; i++)
        if (power == TX_POWER_TABLE[i].label) validPower = true;
      if (!validPower) {
        web.send(400, "text/plain", "invalid transmit power");
        return;
      }
    }
    bool hasPs = web.hasArg("wifips");
    String ps = hasPs ? web.arg("wifips") : "";
    if (hasPs && ps != "min" && ps != "none") {
      web.send(400, "text/plain", "invalid Wi-Fi power-save mode");
      return;
    }
    // Scheduled reboot: rb_mode off|daily|weekly, rb_day 0-6 (weekly),
    // rb_time "HH:MM". Absent fields keep their current values.
    bool hasRb = web.hasArg("rb_mode");
    int newRbMode = rbMode, newRbDay = rbDay, newRbMin = rbMin;
    if (hasRb) {
      String rm = web.arg("rb_mode");
      int nm = rm == "daily" ? 1 : rm == "weekly" ? 2 : rm == "off" ? 0 : -1;
      if (nm < 0) { web.send(400, "text/plain", "invalid reboot mode"); return; }
      newRbMode = nm;
      if (web.hasArg("rb_day")) {
        int d = web.arg("rb_day").toInt();
        if (d < 0 || d > 6) { web.send(400, "text/plain", "reboot day must be 0-6"); return; }
        newRbDay = d;
      }
      if (web.hasArg("rb_time")) {
        String t = web.arg("rb_time"); t.trim();
        int h = -1, mi = -1;
        if (sscanf(t.c_str(), "%d:%d", &h, &mi) != 2 || h < 0 || h > 23 || mi < 0 || mi > 59) {
          web.send(400, "text/plain", "reboot time must be HH:MM");
          return;
        }
        newRbMin = h * 60 + mi;
      }
    }
    if (hasDns) {
      upstreamMode = requestedMode;
      if (requestedMode == UP_CUSTOM) upstreamSaved = requestedIp;
      if (requestedMode == UP_PRESET) upstreamPreset = (uint8_t)presetIdx;
      upstreamSave();
      upstreamApply();
    }
    if (hasTx) { applyTxPower(power); saveTxPowerCfg(); }
    if (hasPs) { applyWifiPs(ps); saveWifiPsCfg(); }
    if (hasRb) { rbMode = newRbMode; rbDay = newRbDay; rbMin = newRbMin; saveRbCfg(); }
    web.send(200, "text/plain", "settings saved");
  });
  web.on("/api/rules/add", HTTP_POST, []() {
    if (web.arg("list") == "allow") handleAllowAdd();
    else if (web.arg("list") == "block") handleAddBlock();
    else web.send(400, "text/plain", "invalid rule list");
  });
  web.on("/api/rules/remove", HTTP_POST, []() {
    if (web.arg("list") == "allow") handleAllowDel();
    else if (web.arg("list") == "block") handleUnblock();
    else web.send(400, "text/plain", "invalid rule list");
  });
  web.on("/api/clients/ban", HTTP_POST, handleBan);
  web.on("/api/rewrites/add", HTTP_POST, []() {
    if (!checkAuth()) { requireAuth(); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
    long minutes = web.arg("m").toInt();
    String message;
    if (!rewriteAdd(web.arg("d").c_str(), web.arg("t").c_str(), (uint32_t)minutes, message)) {
      web.send(400, "text/plain", message); return;
    }
    web.send(200, "text/plain", message);
  });
  web.on("/api/rewrites/remove", HTTP_POST, []() {
    if (!checkAuth()) { requireAuth(); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
    String message;
    if (!rewriteRemove(web.arg("d").c_str(), web.arg("t").c_str(), message)) {
      web.send(400, "text/plain", message); return;
    }
    web.send(200, "text/plain", message);
  });
  web.on("/api/blocking/pause", HTTP_POST, []() {
    if (!checkAuth()) { requireAuth(); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
    long seconds = web.arg("s").toInt();
    blockingOn = false;
    resumeAt = seconds > 0 ? millis() + (uint32_t)seconds * 1000UL : 0;
    web.send(200, "text/plain", "paused");
  });
  web.on("/api/blocking/resume", HTTP_POST, []() {
    if (!checkAuth()) { requireAuth(); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
    blockingOn = true; resumeAt = 0;
    web.send(200, "text/plain", "resumed");
  });
  web.on("/api/blocklist/settings", HTTP_POST, []() {
    if (!checkAuth()) { requireAuth(); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
    if (web.hasArg("u")) {
      String u = web.arg("u"); normalizeUpdateUrl(u);
      String host = u.substring(u.indexOf("://") + 3);
      int slash = host.indexOf('/'); if (slash >= 0) host = host.substring(0, slash);
      int colon = host.indexOf(':'); if (colon >= 0) host = host.substring(0, colon);
      IPAddress ip;
      if ((!ip.fromString(host.c_str()) && host.indexOf('.') < 0) || isLoopbackUpdateUrl(u)) {
        web.send(400, "text/plain", "invalid or local blocklist URL");
        return;
      }
      updateUrl = u;
    }
    if (web.hasArg("h")) {
      int hours = web.arg("h").toInt();
      if (!validUpdateIntervalH(hours)) { web.send(400, "text/plain", "update interval must be 1, 6, 12 or 24 hours"); return; }
      updateIntervalH = hours;
    }
    saveUpdateCfg();
    web.send(200, "text/plain", "blocklist settings saved");
  });
  web.on("/api/blocklist/update", HTTP_POST, []() {
    if (!checkAuth()) { requireAuth(); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
    requestBlocklistUpdate(updateUrl);
    web.send(200, "text/plain", updateStatus);
  });
  web.on("/api/blocklist/uploadstart", HTTP_POST, []() {
    if (!checkAuth()) { requireAuth(); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
    requestBlocklistUpload();
    web.send(200, "text/plain", updateStatus);
  });
  web.on("/api/blocklist/upload", HTTP_POST, handleUploadDone, handleUpload);
  web.on("/api/settings/export", HTTP_GET, handleBackupCfg);
  web.on("/api/settings/import", HTTP_POST, handleRestoreDone, handleRestoreUpload);
  web.on("/api/firmware", HTTP_POST, handleFwUpdateDone, handleFwUpload);
  web.on("/api/firmware/check", HTTP_POST, handleFwCheck);
  web.on("/api/password", HTTP_POST, []() {
    if (!checkAuth()) { requireAuth(); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
    String current = web.arg("current"), next = web.arg("next");
    if (!verifyPassword(current)) { web.send(400, "text/plain", "current password is incorrect"); return; }
    if (next.length() < 10 || next.length() > 64) {
      web.send(400, "text/plain", "new password must be 10..64 characters");
      return;
    }
    applyCredentials(authUser, next);
    saveAuth();
    ArduinoOTA.setPassword(authOtaPass.c_str());
    web.send(200, "text/plain", "password changed");
  });
  web.on("/api/dnscacheflush", HTTP_POST, handleDnsCacheFlush);
  web.on("/api/reboot", HTTP_POST, handleReboot);
  web.on("/api/wifi/forget", HTTP_POST, []() {
    if (!checkAuth()) { requireAuth(); return; }
    if (!checkToken()) { web.send(403, "text/plain", "bad token"); return; }
    if (blUpdateBusy) { web.send(409, "text/plain", "blocklist update in progress - try again when it finishes"); return; }
    web.send(200, "text/plain", "cleared - rebooting into setup portal");
    LittleFS.remove("/wifi.cfg");
    delay(500);
    ESP.restart();
  });
  web.on("/api/cache/flush", HTTP_POST, handleDnsCacheFlush);  // legacy alias
  web.on("/dnslog", HTTP_GET, handleDnsLog);
  web.on("/dnslogclear", HTTP_POST, handleDnsLogClear);
  web.on("/dnslogpause", HTTP_POST, handleDnsLogPause);
  web.on("/querystats", HTTP_GET, handleQueryStats);
  web.on("/querystatsreset", HTTP_POST, handleQueryStatsReset);
  web.on("/settz", HTTP_POST, handleSetTz);
  web.on("/dhcp", handleDhcpToggle);
  web.on("/dhcp/leases", handleDhcpLeases);
  web.on("/dhcp/lease", HTTP_POST, handleDhcpLeaseCtl);
  web.on("/dhcp/pool", HTTP_POST, handleDhcpPool);
  web.on("/dhcp/reserve", HTTP_POST, handleDhcpReserve);
  web.on("/dhcp/unreserve", HTTP_POST, handleDhcpUnreserve);
  web.on("/setstaticip", HTTP_POST, handleSetStaticIp);
  web.on("/setwifi", HTTP_POST, handleSetWifi);

  web.on("/sigrequire", handleSigRequire);
  web.on("/alias", HTTP_POST, handleAlias);
  web.on("/factoryreset", HTTP_POST, handleFactoryReset);
  web.on("/wifiscan", HTTP_GET, handleWifiScan);
  // Silence the "[E][WebServer.cpp] request handler not found" spam from
  // browsers (favicon) and LAN scanners: explicit 204 + quiet 404.
  web.on("/favicon.ico", []() { web.send(204); });
  web.onNotFound([]() { web.send(404, "text/plain", "not found"); });
  web.begin();

  // Network OTA was previously unauthenticated: anyone on the LAN could
  // push firmware. Gate it with the dashboard password.
  ArduinoOTA.setHostname("s3adblock");
  ArduinoOTA.setPassword(authOtaPass.c_str());
#ifdef SINGLE_APP
  LOGN("single-app build: network firmware OTA disabled (flash over USB)");
#else
  ArduinoOTA.begin();
#endif

  if (dhcpEnabled) {
    initDhcpPool();
    dhcpSock.begin(DHCP_PORT);
    LOGN("DHCP server enabled on :67");
  }

  LOGN("DNS :53 (UDP+TCP) + dashboard :80 + OTA up");
}

void loop() {
#ifndef SINGLE_APP
  ArduinoOTA.handle();
#endif
  // Long-press BOOT (GPIO0) for 5 s while running: forget the saved WiFi,
  // reset the dashboard login to admin/admin (the recovery path for a
  // forgotten password) and reboot into the captive portal. Safe on the S3 because the strapping pin
  // is only sampled at reset, not while the firmware runs.
  {
    static uint32_t bootDownSince = 0;
    if (digitalRead(BOOT_PIN) == LOW) {
      if (bootDownSince == 0) bootDownSince = millis() ? millis() : 1;
      else if ((uint32_t)(millis() - bootDownSince) >= BOOT_RESET_HOLD_MS) {
        LittleFS.remove("/wifi.cfg");
        resetAuthToDefaults();
        LOGN("[setup] BOOT held 5 s -> cleared saved WiFi + dashboard login (admin/admin), rebooting into setup portal");
        delay(300);
        ESP.restart();
      }
    } else {
      bootDownSince = 0;
    }
  }
  web.handleClient();
  rewriteMaintain();
  // Persist query log + domain stats to flash at most once a minute.
  // Skipped while a blocklist fetch is staging: qdFlush writes LittleFS and
  // the blfetch task is writing /blocklist.new at the same time.
  if (qdDirty && !blUpdateBusy && (uint32_t)(millis() - qdFlushMs) > QD_FLUSH_MS) qdFlush();
  bool busy = false;
  if (!blockingOn && resumeAt && (int32_t)(millis() - resumeAt) >= 0) {
    blockingOn = true; resumeAt = 0;
  }
  // Scheduled reboot: fires once per matching local minute. Requires SNTP
  // sync (time() > ~2020) so "daily 04:00" means real wall-clock time.
  // rbFiredSlot (persisted in /rb.cfg) stops a reboot inside the fire
  // minute from re-triggering forever.
  // Deferred while a blocklist fetch owns LittleFS (qdFlush/saveRbCfg below
  // write flash); the slot check re-fires on a later minute if still due.
  if (rbMode && !blUpdateBusy && (uint32_t)time(nullptr) > 1600000000UL) {
    int64_t le = (int64_t)time(nullptr) + (int64_t)tzOffsetMin * 60;
    int32_t tod, dow; rbLocalParts(le, tod, dow);
    if (tod == rbMin && (rbMode == 1 || dow == rbDay)) {
      int32_t slot = (int32_t)(le / 60);
      if (slot != rbFiredSlot) {
        rbFiredSlot = slot;
        saveRbCfg();
        LOGN("[rb] scheduled reboot time reached");
        qdFlush();
        delay(400);
        ESP.restart();
      }
    }
  }
  if (handleDns()) busy = true;
  if (pollUpstream(dnsBuf, DNS_BUF_SIZE)) busy = true;
  expirePending();
  if (handleTcpDns()) busy = true;
  if (dhcpEnabled && handleDhcp()) busy = true;

  // Reconnect WiFi if the AP/router rebooted (connectWiFi() only ran at boot).
  // Throttled so a down network doesn't busy-loop; DNS is broken while
  // offline anyway, so a blocking 15 s retry here is acceptable.
  // Failsafe: a radio that flaps for ~5 min straight is wedged - reboot
  // to get a clean WPA rekey instead of CCMP-replay looping forever.
  static uint32_t lastRetryMs = 0;
  static uint8_t wifiFailStreak = 0;
  if (WiFi.status() != WL_CONNECTED) {
    uint32_t nowW = millis();
    if (nowW - lastRetryMs >= 10000UL) {
      lastRetryMs = nowW;
      busy = true;
      // connectWiFi() reads /wifi.cfg from LittleFS - skip while the blfetch
      // task owns the filesystem (the fetch dies with the socket anyway and
      // the empty-list auto-update retries once WiFi is back).
      if (!blUpdateBusy && connectWiFi()) {
        wifiFailStreak = 0;
        upstreamApply();  // DHCP lease may have changed (matters for router mode)
        sntpApply();      // WiFi just came back - (re)start the clock if needed
        rebindNetServices();  // sockets + mDNS go deaf across an outage
      } else if (++wifiFailStreak >= 12) {
        LOGN("[wifi] offline ~5 min, rebooting to recover radio");
        delay(500);
        ESP.restart();
      }
    }
  } else {
    wifiFailStreak = 0;
  }

  // Track DNS activity for idle-gated remote fetch (set in handleDns/pollUpstream)
  if (pendingCount > 0) lastDnsActivityMs = millis();

  // Remote blocklist update handoff: the blfetch task only downloads; the
  // commit (validate + verify + bloom rebuild) runs here on loopTask. While
  // a fetch is in flight, surface throttled progress in updateStatus.
  if (blDlDone) {
    finishBlocklistUpdate();
  } else if (blUpdateBusy) {
    static uint32_t blStatMs = 0;
    if (blDlTotal && (uint32_t)(millis() - blStatMs) > 2000) {
      blStatMs = millis();
      updateStatus = String(blDlUpload ? "uploading" : "downloading") +
                     " blocklist... " +
                     String((uint32_t)((uint64_t)blDlBytes * 100 / blDlTotal)) + "%";
    }
  }

  // Idle-gated remote blocklist auto-update (only when DNS has been quiet).
  // The download runs on the blfetch task, so DNS stays up during the fetch;
  // only the brief commit stalls lookups (and the list is already dropped,
  // so lookups fail open anyway). An empty blocklist retries every 60 s so
  // a fresh device - or a failed fetch - self-heals.
  if (updateUrl.length() && !blUpdateBusy) {
    uint32_t now = millis();
    uint32_t intervalMs = (numHashes == 0) ? 60000UL : updateIntervalH * 3600000UL;
    if (lastCheckMs == 0) {
      // Boot: fetch soon when empty, otherwise wait a full interval.
      lastCheckMs = (numHashes == 0) ? (now - intervalMs) : now;
    } else if ((now - lastCheckMs) >= intervalMs &&
               (now - lastDnsActivityMs) >= REMOTE_FETCH_IDLE_MS) {
      lastCheckMs = now;
      requestBlocklistUpdate(updateUrl);
    }
  }

  // Yield CPU to FreeRTOS idle task when there is no active traffic.
  // This allows the CPU to enter its low-power idle (WFI) state.
  // Combined with modem sleep (see applyWifiPs) this is the main idle
  // cooler; TX power alone only affects TX bursts.
  if (!busy) {
    delay(1);
  }
}
