#pragma once
// Persistent client/device aliases ("Living Room TV" instead of a bare IP).
//
// Identity model:
//  - MAC-keyed alias: primary identity. Survives DHCP IP changes. Only
//    created when the client's MAC is actually known (non-zero ARP entry).
//  - IP-keyed alias: fallback for clients whose MAC lookup failed. Bound to
//    the IP, so it can follow an IP reassignment — inherent DHCP limitation,
//    documented in the README.
// Lookup order in aliasFind(): MAC first, then IP.
//
// Persisted in /aliases.cfg, one record per line:
//   mac:aa:bb:cc:dd:ee:ff<TAB>Name
//   ip:192.168.1.5<TAB>Name
// Bounded (ALIAS_MAX records, ALIAS_NAME_MAX-char names), validated with the
// pure helpers in qol_util.h. Writes go through a .tmp + rename so a power
// loss mid-write cannot corrupt the file.

#include <Arduino.h>
#include <stdint.h>

#define ALIAS_MAX 64
#define ALIAS_NAME_MAX 32
#define ALIASES_PATH "/aliases.cfg"

void aliasesLoad();   // call once during setup()

// Validate a user-supplied alias name (see qol_util.h for the rules).
bool aliasNameOk(const String& name);

// Set or replace the alias for a key. key is "mac:AA:BB:CC:DD:EE:FF" or
// "ip:A.B.C.D". Returns false on invalid input or a full table.
bool aliasSet(const String& key, const String& name);

// Remove the alias stored under key. Returns true if one was removed.
bool aliasRemove(const String& key);

// Remove whatever alias applies to a client identified by ip (+ optional
// known MAC). Used by the dashboard "remove name" action.
bool aliasRemoveForClient(uint32_t ip, const uint8_t* mac);

// Look up the display name for a client. mac may be nullptr/all-zero.
// Returns "" when no alias applies.
String aliasFind(uint32_t ip, const uint8_t* mac);

// Iteration (backup export) and batch reset (backup restore).
int aliasesCount();
// Fills keyOut ("mac:.." / "ip:..") and nameOut. Returns false if idx is bad.
bool aliasGet(int idx, String& keyOut, String& nameOut);
// Iteration (backup export). Bulk restore writes /aliases.cfg directly
// and lets the next boot's aliasesLoad() pick it up — no in-memory reset
// helper is needed.
