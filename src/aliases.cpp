#include "aliases.h"
#include "qol_util.h"
#include <LittleFS.h>

struct AliasRec {
  bool hasMac;
  uint8_t mac[6];
  uint32_t ip;          // big-endian, same form as (uint32_t)IPAddress
  char name[ALIAS_NAME_MAX + 1];
};
static AliasRec aliasRecs[ALIAS_MAX];
static int numAliases = 0;

static bool aliasKeyValid(const String& key, bool* isMac) {
  if (key.length() < 4) return false;
  if (key.startsWith("mac:")) {
    *isMac = true;
    uint8_t m[6];
    return qolParseMac(key.c_str() + 4, m) != 0;
  }
  if (key.startsWith("ip:")) {
    *isMac = false;
    uint32_t ip;
    return qolParseIpv4(key.c_str() + 3, &ip) != 0;
  }
  return false;
}

static bool aliasRecMatch(const AliasRec& r, bool isMac, const String& key) {
  if (r.hasMac != isMac) return false;
  if (isMac) {
    uint8_t m[6];
    if (!qolParseMac(key.c_str() + 4, m)) return false;
    return memcmp(r.mac, m, 6) == 0;
  }
  uint32_t ip;
  if (!qolParseIpv4(key.c_str() + 3, &ip)) return false;
  return r.ip == qolIpv4ToIpAddr(ip);
}

bool aliasNameOk(const String& name) {
  return qolAliasNameValid(name.c_str()) != 0;
}

static void saveAliases() {
  File f = LittleFS.open(String(ALIASES_PATH) + ".tmp", "w");
  if (!f) return;
  char macStr[24];
  for (int i = 0; i < numAliases; i++) {
    AliasRec& r = aliasRecs[i];
    if (r.hasMac) {
      snprintf(macStr, sizeof(macStr), "mac:%02x:%02x:%02x:%02x:%02x:%02x",
               r.mac[0], r.mac[1], r.mac[2], r.mac[3], r.mac[4], r.mac[5]);
    } else {
      IPAddress ip(r.ip);
      snprintf(macStr, sizeof(macStr), "ip:%s", ip.toString().c_str());
    }
    f.print(macStr);
    f.print('\t');
    f.println(r.name);
  }
  f.close();
  LittleFS.rename(String(ALIASES_PATH) + ".tmp", ALIASES_PATH);
}

void aliasesLoad() {
  numAliases = 0;
  File f = LittleFS.open(ALIASES_PATH, "r");
  if (!f) return;
  while (f.available() && numAliases < ALIAS_MAX) {
    String line = f.readStringUntil('\n');
    line.trim();
    if (!line.length()) continue;
    int tab = line.indexOf('\t');
    if (tab <= 0) continue;
    String key = line.substring(0, tab);
    String name = line.substring(tab + 1);
    name.trim();
    bool isMac = false;
    if (!aliasKeyValid(key, &isMac) || !aliasNameOk(name)) continue;
    AliasRec& r = aliasRecs[numAliases];
    memset(&r, 0, sizeof(r));
    r.hasMac = isMac;
    if (isMac) {
      qolParseMac(key.c_str() + 4, r.mac);
    } else {
      uint32_t ip;
      qolParseIpv4(key.c_str() + 3, &ip);
      r.ip = qolIpv4ToIpAddr(ip);
    }
    strncpy(r.name, name.c_str(), ALIAS_NAME_MAX);
    r.name[ALIAS_NAME_MAX] = 0;
    numAliases++;
  }
  f.close();
}

bool aliasSet(const String& key, const String& name) {
  bool isMac = false;
  if (!aliasKeyValid(key, &isMac) || !aliasNameOk(name)) return false;
  for (int i = 0; i < numAliases; i++) {
    if (aliasRecMatch(aliasRecs[i], isMac, key)) {
      strncpy(aliasRecs[i].name, name.c_str(), ALIAS_NAME_MAX);
      aliasRecs[i].name[ALIAS_NAME_MAX] = 0;
      saveAliases();
      return true;
    }
  }
  if (numAliases >= ALIAS_MAX) return false;
  AliasRec& r = aliasRecs[numAliases];
  memset(&r, 0, sizeof(r));
  r.hasMac = isMac;
  if (isMac) {
    qolParseMac(key.c_str() + 4, r.mac);
  } else {
    uint32_t ip;
    qolParseIpv4(key.c_str() + 3, &ip);
    r.ip = qolIpv4ToIpAddr(ip);
  }
  strncpy(r.name, name.c_str(), ALIAS_NAME_MAX);
  r.name[ALIAS_NAME_MAX] = 0;
  numAliases++;
  saveAliases();
  return true;
}

bool aliasRemove(const String& key) {
  bool isMac = false;
  if (!aliasKeyValid(key, &isMac)) return false;
  for (int i = 0; i < numAliases; i++) {
    if (aliasRecMatch(aliasRecs[i], isMac, key)) {
      for (int j = i; j < numAliases - 1; j++) aliasRecs[j] = aliasRecs[j + 1];
      numAliases--;
      saveAliases();
      return true;
    }
  }
  return false;
}

bool aliasRemoveForClient(uint32_t ip, const uint8_t* mac) {
  // Prefer removing the MAC-keyed alias (the durable identity); fall back to
  // the IP-keyed one.
  if (mac && !qolMacIsZero(mac)) {
    char key[24];
    snprintf(key, sizeof(key), "mac:%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    if (aliasRemove(String(key))) return true;
  }
  IPAddress ipObj(ip);
  String key = "ip:" + ipObj.toString();
  return aliasRemove(key);
}

int aliasesCount() { return numAliases; }

bool aliasGet(int idx, String& keyOut, String& nameOut) {
  if (idx < 0 || idx >= numAliases) return false;
  AliasRec& r = aliasRecs[idx];
  if (r.hasMac) {
    char m[24];
    snprintf(m, sizeof(m), "mac:%02x:%02x:%02x:%02x:%02x:%02x",
             r.mac[0], r.mac[1], r.mac[2], r.mac[3], r.mac[4], r.mac[5]);
    keyOut = m;
  } else {
    IPAddress ip(r.ip);
    keyOut = "ip:" + ip.toString();
  }
  nameOut = r.name;
  return true;
}

String aliasFind(uint32_t ip, const uint8_t* mac) {
  if (mac && !qolMacIsZero(mac)) {
    for (int i = 0; i < numAliases; i++) {
      AliasRec& r = aliasRecs[i];
      if (r.hasMac && memcmp(r.mac, mac, 6) == 0) return String(r.name);
    }
  }
  for (int i = 0; i < numAliases; i++) {
    AliasRec& r = aliasRecs[i];
    if (!r.hasMac && r.ip == ip) return String(r.name);
  }
  return String("");
}
