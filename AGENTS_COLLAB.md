# AGENTS_COLLAB.md — Agent Handoff & Change Log

> **Maintenance rule (also in `AGENTS.md`):** every agent must read this file
> before starting work and update it before finishing — append a dated entry to
> §4 for every code/config/behavior change, and keep the earlier sections
> describing the *current* state. Commit it together with the changes. It documents the architecture, every
feature/change implemented so far, and the gotchas that will bite you.
`AGENTS.md` holds git rules; `README.md` holds user-facing build docs.

---

## 1. Project

ESP32-S3 (**N16R8**: 16 MB quad flash + 8 MB OCTAL PSRAM) network-wide
DNS ad-blocker. The device is a DNS server (UDP+TCP :53) that filters
queries against a signed domain blocklist (bloom filter in PSRAM),
custom rules, rewrites, per-client bans/aliases, and serves a single-page
dashboard + captive setup portal over HTTP.

- Firmware: `src/main.cpp` (~4700 lines, Arduino framework)
- Dashboard HTML/JS/CSS: `src/dashboard_html.h` (single PROGMEM string,
  ~800 lines — markup + `<style>` + `<script>` all inline)
- Pure helpers + host tests: `src/qol_util.h`, `test/test_qol.cpp`
- Blocklist tooling: `tools/build_blocklist.py`, `tools/sign_blocklist.py`
- `data/blocklist.bin` is the LittleFS image content (flashed to the
  `littlefs` partition); `docs/` is the GitHub Pages site.

## 2. Build / flash / test

PlatformIO. **Always pass an explicit env** — bare `pio run` also builds
`native` (host tests) which fails without g++.

```bash
pio run -e s3 -e s3-usb      # build both firmware envs
pio run -e s3 -t upload --upload-port COM3   # flash (see env note)
pio test -e native           # host unit tests for qol_util.h
```

- `s3` = serial logs on UART0 bridge (the "UART"/COM port). **Use this
  env for this board's COM3.** `s3-usb` = logs on native USB-OTG pins.
- `platformio.ini` documents both; `board_build.filesystem = littlefs`,
  `partitions.csv` defines app/littlefs/storage.
- `pio` may not be on PATH in all shells: `~/.platformio/penv/Scripts/pio.exe`.

## Dashboard UI structure
- **Layout**: Fixed sidebar navigation (200px width, sticky below header) on the left, main content area on the right. Sidebar begins with the brand and device/upstream status pills, followed by section links. Mobile (<768px): sidebar becomes a slide-in overlay; its brand and status pills are visible only while open.
- **Pages**: Overview, Query Log, Statistics, Blocklist & Rules, Rewrites, Clients, Network, Device — each in its own `<section>` with unique `id`.
- **Section switching**: `showSec(id)` function toggles `hidden` attribute on sections and updates sidebar link `.on` class.
- **Header**: Date/time pills, theme toggle, Flush DNS button, Reboot button, and Log Out button. Brand and device/upstream status pills sit at the top of the sidebar.
- **Responsive**: Desktop sidebar starts at the page top, overlays the left side of the sticky top bar, and fills the viewport height; mobile sidebar is fixed off-screen until opened, with its brand/status group at the top beside the hamburger. Mobile header keeps stacked date/time pills immediately left of the theme toggle.

## 3. Firmware architecture (src/main.cpp)

### DNS datapath
- `handleDns()` — UDP :53. `parseQuery()` → dedup (`queryStatDedup`,
  2.5 s retry window) → ban/allowlist/blocklist check → rewrite answer
  (`buildRewriteAnswer`) → else forward upstream.
- Forwarded queries get their DNS ID rewritten to the `pending[]` slot
  index; `pollUpstream()` restores the original ID on reply. `pending[]`
  is transport-agnostic in principle (clientIP/port/origID/qtype/dom).
- `forwardUpstreamSync()` — blocking UDP relay used by TCP DNS clients
  (`handleTcpDns`, single global `tcpDnsClient`).
- `DNS_BUF_SIZE=1232` (EDNS), `MAX_PENDING=32`, `MAX_CLIENTS=96`.

### Upstream resolver
- `DNS_PRESETS[]` table (~line 130): named presets — `cf` (1.1.1.1,
  **default**), `cfmal`, `cfam`, `google`, `adguard`, `adguardfam`,
  `quad9`, `opendns`, `mullvad`, plus `builtin`/`router`/`custom` modes
  (`UpstreamMode`, `UP_PRESET`). `UPSTREAM_FALLBACK` = 1.1.1.1.
- Persisted in `/upstream.cfg` (LittleFS); `/api/config` GET+POST,
  backup export/import all round-trip `dns_mode`+`dns_ip`.
- **All upstream traffic is plain UDP :53.** DoT/DoH was researched and
  spec'd (see §6) but NOT implemented — no TLS DNS client exists.

### Blocking & rewrites
- Blocklist: signed `.bin` in LittleFS (`CADB` v1 header + sorted 40-bit
  FNV-1a hash table). `tools/build_blocklist.py` now defaults to
  `bloom_bits=0` (hash-only on LittleFS, 0 bloom bytes on flash) and
  collapses redundant subdomains (`--no-collapse` to keep, `--bloom-bits N`
  for legacy embedded-bloom v1).
- Bloom filter: when `bloom_bits==0` on disk, `buildPsramBloomFromFlash()`
  builds a PSRAM-only power-of-two Bloom filter at boot/swap (up to 2 MB,
  >= 1 MB PSRAM reserved, ~1% FPR target, `k` clamped 1..16) from
  `splitmix64(h40)` (`bloomFromH40=true`); legacy v1 files with embedded
  bloom continue to load via `allocBloom()` and raw `h64`. Remote fetch
  gated by `REMOTE_FETCH_IDLE_MS` (3 s DNS idle). `WiFiClientSecure` used
  with `setInsecure()` for blocklist/fwcheck downloads.
- Custom blacklist (`/custom.txt`) and whitelist (`/allow.txt`) use sorted
  40-bit hashes with full-domain equality checks to prevent hash collisions
  from matching a different rule. Both walk parent suffixes (not bare TLDs);
  whitelist overrides blacklist/blocklist. Rule writes stage to `.tmp`,
  rename atomically, roll back RAM state on failure, and report duplicate,
  missing, full-list, and storage errors through the API.
- Rewrites: `RewriteEntry` table, `rewriteFind`/`rewriteFindKind`,
  kinds A/AAAA/CNAME-alias; TTL ≤30 s, timed entries require SNTP sync.
  Persisted in `/rewrites.cfg`; loading rejects malformed expiry values,
  duplicate kinds, and alias/address conflicts.
- Aliases (client names): `src/aliases.cpp/.h`, `/alias` endpoint.

### Stats & logging (PSRAM)
- `DnsLogEnt` ring (`dnsLogBuf`, `DNS_LOG_CAP`) — per-query log served at
  `/dnslog`. Entry fields include `ts` (epoch or boot-uptime if
  unsynced — dashboard treats `ts<=1600000000` as "up H:MM:SS").
- `BlockStatEnt queryStatBuf` (`QUERYSTAT_CAP=512`, `STAT_PROBE=8`) —
  per-(domain,client-ip) counters **`a`=allowed, `b`=blocked,
  `f`=failed, `w`=rewritten**. `DL_*` enum: ALLOWED=0, BLOCKED=1,
  FAILED=2, **REWRITTEN=3** (stats-only; dnsLog still logs rewrites as
  ALLOWED+reason 6). Served at `/querystats`.
- **`QD_MAGIC` MUST be bumped whenever `DnsLogEnt`/`BlockStatEnt` layout
  changes** — `qdLoad()` reads the buffer raw; wrong size = snapshot
  discarded. Currently `QD4`.
- `totalAllowed/Blocked/Rewritten`, `totalDomains` etc. in `stats.json`
  (`/stats.json`, `/api/stats`).

### DHCP server (optional, off by default)
- `handleDhcp()` answers DISCOVER/REQUEST on UDP 67; pool = device /24
  `.100-.200`, lease 24 h, device offers itself as DNS+gateway.
- `DhcpLease` RAM table (`MAX_DHCP_LEASES`=32): mac, BE ip, expires,
  active, `hostname[33]` (cleaned option-12 via `dhcpHostClean`, also
  feeds `dhcpAutoName` aliasing). REQUEST renews expiry; DISCOVER/REQUEST
  refresh hostname.
- Endpoints: `GET /dhcp/leases` → `{pool,lo,hi,leases:[{ip,mac,host,name?,
  left,res?}],res:[{mac,ip,name?}]}`; `POST /dhcp/lease` (`op=release|
  renew`, `mac=` or `ip=`); `POST /dhcp/pool` (`lo`,`hi` last octets);
  `POST /dhcp/reserve` / `/dhcp/unreserve` (`mac`,`ip`). Toggle: `POST
  /dhcp`. Dashboard: `#dhcpWrap` table inside Settings → Network
  addressing card, polls via the 3 s settings hook (`loadDhcp`).
- Static leases: `dhcpReserves[MAX_DHCP_RES=16]` — MAC→IP pinning checked
  first in `assignDhcpIP` (`dhcpResIp`/`dhcpIpFree`); reserved IP must be
  in the device /24, not .0/.255/self/gateway. Pool range configurable
  (`dhcpPoolLo/Hi`, default 100–200). All persisted in `/dhcp.cfg`
  (line 1 enabled flag, then `pool=lo,hi`, then `r=mac=ip` lines —
  legacy single-line files still load).

### Web server & auth
- `WebServer web` on :80. Captive-portal routes (`/`, `/wifiscan`,
  `/settxpower`, `/save-wifi`, portal redirect helpers) registered in
  portal mode; dashboard routes in normal mode.
- Auth: SHA-256(salt||password) verifier in LittleFS, default
  `admin`/`admin` (`DEFAULT_AUTH_USER/PASS`), session cookie + CSRF
  token, 5-bad-tries/60 s brute-force brake. OTA password is *derived*,
  shown on dashboard.
- Backup: `/api/settings/export|import` — excludes WiFi creds + dashboard
  password, validated, staged writes.
- Factory reset via BOOT button (~5 s) or `/factoryreset`.

### Dashboard (`src/dashboard_html.h`)
Single HTML doc: `<style>` then markup then `<script>`. Layout: sticky
sidebar navigation (200px) + main content area (flex). Sections
in sidebar: Overview, Query Log (`#dnslog`), Statistics (`#qstats`),
Blocklist & Rules (`#lists`), Rewrites (`#rewrites`), Clients (`#clients`),
Network (`#settings`), Device (`#device`).

Brand and device IP/upstream resolver status sit above the sidebar links;
date/time and theme/flush/reboot/logout actions remain in the top header.
IP and resolver pills are state-colored; date and time use neutral styling.
Overview shows live query stats and blocking controls.
Query Log timezone selector displays only the UTC offset until opened, when
each option includes its representative city.

JS conventions: `const $=id=>...`, `el(tag,text,class)`, `api(path,data)`
(fetch wrapper w/ auth+token), `toast()`, `fmt()`. State vars prefixed
per-section (`dl*`, `qs*`, `c*`). Sections lazy-load on tab switch
(`loadDnsLog`, `loadQStats`); dnslog+qstats re-poll every 3 s while open.

**Responsive**: Desktop (≥768px): fixed sidebar (200px) + main content.
Mobile (<768px): collapsible hamburger sidebar (slide-in overlay, auto-close
on navigation/backdrop click, body scroll lock). Breakpoints:
- **768px**: reduced padding (10px/12px), tiles 2-column, hero 32px,
  buttons/inputs 32px min-height, tables 12px font min-width 550px
- **480px**: tiles 1-column, hero 26px, buttons/inputs 30px min-height,
  main padding 8px/10px, tables min-width 500px, tighter typography

**After ANY `<script>` edit, regenerate the check file** (brace/paren
balance gate used before builds):

```bash
python -c "import re;h=open('src/dashboard_html.h',encoding='utf-8').read();m=re.search(r'<script>(.*)</script>',h,re.S);open('dash_check.js','w',encoding='utf-8').write(m.group(1))"
python -c "import esprima;esprima.parseScript(open('dash_check.js',encoding='utf-8').read());print('JS syntax OK')"
```

Balance alone is NOT enough — a syntax error (e.g. `|0 s`) passes the
brace/paren check but kills the whole `<script>` and the dashboard shows
a black screen. Always run the esprima parse too (`pip install esprima`
once per machine).

## 4. Implemented changes (chronological, latest last)

1. **Broken blacklist/whitelist/rewrite fix** — root cause was a 23-line
   debug `LOG`/table dump inside `handleDns()` printing on every query
   (Serial0 UART bridge blocked the network stack). Removed; verified
   live via API. *Lesson: never log per-packet on Serial0.*
2. **Deep-red blocking color** — `--bad`/`--s-blocked`/`--bad-ink`/
   `--bad-wash` vars reworked in both themes (light `#b91c1c`, dark
   `#dc2626`/`#f87171`).
3. **Typography overhaul** — modern scale: body 15px/1.55, h2 17px/600,
   h3 13.5px, hero 56px, uppercase tracked table headers, tabular-nums
   on numeric cells, mono stack w/ fallbacks.
4. **Logout button** — was `ghost` class; now standard `<button>` style.
5. **Header pills** — IP (`pBlock`, `IP · <address>`) and resolver
   (`pUp`, resolver name+IP) stack at the left; both are state-colored
   pills with filled green/red states and white text. Date (`pDate`) and
   time (`pTime`) stack at right, time above date, in neutral styling.
   `pUpT` uptime pill removed. `blkState` hero badge is `.badge.solid` —
   solid green (on) / amber (paused w/ auto-resume) / red (paused ∞), no dot.
   Header actions are theme, Flush DNS, Reboot, Log Out.
6. **DNS preset selector** — see §3. Plain-DNS banner removed
   (`plainBanner`, `plainFallback` hardcode deleted); `pUp` shows
   resolver name+IP.
7. **Rename modal** — client Rename uses in-UI `#rnDlg`/`#rnForm`/
   `#rnName` (was `prompt()`). Empty = delete name (`del:1`), unchanged
   = no-op. CSS ~line 115, JS ~line 569.
8. **Captive-portal TX-power popup** — gear button + modal in
   `portalPage()`; POST `/settxpower` (no auth, portal is open) validates
   via `applyTxPower`/`saveTxPowerCfg`, applies live + persists
   `/txpower.cfg`. Portal still forces 8.5 dBm on setup AP at boot.
9. **Query-log JSON bug fix** — `handleDnsLog` emitted `"q":1","r":`.
   `/dnslog` returned malformed JSON → silent `try/catch` → empty table.
   Fixed quoting; *always hexdump-verify new JSON endpoints*.
10. **Query-log dates/filters** — `fmtDate`/`fmtStamp` → `15-Jan-26`;
    pre-sync entries show `up H:MM:SS` and are excluded from date filter.
    Toolbar filters: client **combobox** (`#dlCombo`, searches
    IP/name/MAC — `dlClientMap` built from `last.clients` + log, zero
    MACs `00:00:..` treated as absent), result `<select>`, date input,
    free-text **suggestive search** (`#dlSug`, suggestions = domains+IPs
    from log, only while typing, substring match; reason removed from
    haystack → matches domain/IP/result). Timestamp cell = two lines:
    date then `02:32:05 PM` (12-h + seconds, selected-TZ aware via
    shifted-Date UTC getters).
11. **Timezone control** — label `UTC` + native `<select id=tzOff>`;
    options are `+05:30 Mumbai` style (no `UTC` prefix; 0-offset city =
    `London`). *A modal picker was built then reverted at user request.*
12. **Statistics page** — `Top` number input (10..`qsData.cap`=512,
    default max) limits rows; `Rewritten` segment button + table column;
    per-count color coding (`.qc-g/.qc-b/.qc-w/.qc-ac` → good/bad/warn/
    accent ink vars). Required firmware `BlockStatEnt.w` + `DL_REWRITTEN`
    (§3) — rewrites no longer inflate `a` in per-domain stats (global
    `totalAllowed` still counts them).
13. **Git/GitHub** — repo live at
    github.com/HatesBeingSocial/ESP32-S3-N16R8-AdBlocker (**SHA-256
    object format** — local repo re-inited to match). `.gitignore`
    covers `.pio`, `src/secrets.h`, `.cache/`, `compile_commands.json`,
    `s.json`, `nul`, `*.zip`, `__pycache__/`, `tools/*.key`.
    **Note:** the working-tree `.gitignore` was observed reverting to an old
    version twice — a `tools/hooks/pre-commit` guard now hard-blocks secret
    files regardless. Every clone must run `git config core.hooksPath tools/hooks`
    once (see AGENTS.md → Secrets guard).
14. **Repo identity cleanup (2026-12-23)** — README fully rewritten for the
    current feature set (was a stale "port, untested" doc); LICENSE copyright
    → `HatesBeingSocial`; `src/blocklist_pubkey.h` regenerated with the
    owner's own ECDSA P-256 keypair (private key at `tools/blocklist_signing.key`,
    gitignored — add it as the `BLOCKLIST_SIGN_KEY` repo secret for signed
    blocklist updates); firmware header comment de-ported. `AGENTS.md` gained
    the AGENTS_COLLAB maintenance rule + a Secrets guard section;
    `tools/hooks/pre-commit` blocks secret files even if `.gitignore` reverts
    (enable per clone: `git config core.hooksPath tools/hooks`).
15. **CI checkout SHA-256 fix (2026-12-23)** — repo uses SHA-256 object
    format (`extensions.objectformat=sha256`); `actions/checkout@v5` ran
    plain `git init` (SHA-1) and fetch failed with "mismatched algorithms".
    Bumped all three workflows (`ci.yml`, `release.yml`, `sync-pages.yml`)
    to `actions/checkout@v6` — v6.0.3+ detects the repo hash algorithm via
    the API and runs `git init --object-format=sha256`. Do not downgrade
    below v6.0.3.
16. **Blocklist auto-update setup (2026-12-23)** — verified the whole
    chain: firmware default URL → Pages `docs/blocklist.bin[+.sig]`,
    idle-gated 1/6/12/24 h schedule, ECDSA verify vs `blocklist_pubkey.h`.
    Found `docs/blocklist.bin.sig` was stale (signed with the pre-`84b743b`
    key) — re-signed with `tools/blocklist_signing.key` (restored locally,
    gitignored) and verified VALID against the committed pubkey. Still
    needed outside the repo: enable GitHub Pages (main /docs) and add the
    `BLOCKLIST_SIGN_KEY` Actions secret (PEM contents of the signing key)
    so `sync-pages.yml`/`release.yml` produce signed builds.
17. **Custom blocks dead without blocklist (2026-12-23)** — `handleDns()`
    and `handleTcpDns()` gated `isBlocked()` behind `numHashes != 0`, so
    with no/empty blocklist loaded even custom block rules never ran
    ("blocking does not work at all"). Dropped the guard in both paths and
    added an early `!numCustom && !numHashes` return inside `isBlocked()`
    (inFlash already fails safe on numHashes==0; custom check is
    unconditional). Whitelist/rewrite paths reviewed — no bugs found;
    rewrite still requires SNTP sync by design (TTL ≤30 s). NOTE: the
    ~8.7 MB `tools/blocklist.bin` (1.7M domains) exceeds the ~5.9 MB
    dashboard/remote staging limit — upload/OTA of it is rejected by
    design; use `data/` (~865 KB) or `docs/` (~728 KB) builds.
18. **Upload reboot + staging space (2026-12-23)** — user report: blocklist
    upload drops the connection and the device restarts with the old list.
    Likely cause: commit validation (sorted-hash scan + SHA-256 pass over
    multi-MB files) and remote `writeToStream` stalled the loop past the
    5 s task watchdog. Changes: (a) TWDT re-init to 30 s in `setup()`
    (`esp_task_wdt_deinit`/`init`/`add` — this core has no
    `esp_task_wdt_reconfigure`; re-subscribes loopTask + idle tasks);
    (b) `esp_task_wdt_reset()` feeds added in the bloom read, sorted-hash
    scan and `sha256File` loops; (c) `beginBlocklistSwap()` now deletes
    the LIVE list up front — staging needs ~1x file size not ~2x, so the
    ~8.7 MB `tools/blocklist.bin` now fits; trade-off: failed/interrupted
    downloads leave no blocklist until next success (custom rules still
    work; empty list retries remote fetch every 60 s → self-heals);
    (d) dashboard `upload()` keeps a "still working" toast every 4 s
    during the transfer+commit and a delayed hint toast on failure
    (`dash_check.js` regenerated, brace/paren balance verified).
19. **PSRAM-only Bloom & `build_blocklist.py` optimization (2026-12-23)** —
    Moved Bloom storage out of LittleFS into PSRAM without breaking `CADB` v1
    compatibility or signatures: `tools/build_blocklist.py` now defaults to
    `bloom_bits=0` (hash table only on LittleFS), collapses redundant
    subdomains matching `isBlocked()` (`--no-collapse` to opt out), computes
    `fnv64` in a single pass, validates domains safely (`www.com` no longer
    collapses to `com`, rejects IPv4/invalid labels/`[Adblock` headers), adds
    `User-Agent`/retries/`--strict`, prints per-source parsed/+new/dup/kept/collapsed
    counts, and warns on `>5.97 MB` OTA / `>11.94 MB` LittleFS limits
    (`--bloom-bits N` still embeds legacy v1 bloom). Note: `DEFAULT_SOURCES` in
    the working tree was already trimmed by the user (`pro`, `popupads`,
    `gambling`, `tif.medium`) and was left untouched. In `src/main.cpp`, added
    `splitmix64()`, `pickPsramBloomBits()`, `optimalBloomK()`,
    `buildPsramBloomFromFlash()`, and `bloomFromH40` so `bloom_bits==0` builds
    a PSRAM-only power-of-two Bloom filter (2 MB cap, 1 MB PSRAM reserve,
    ~1% FPR target, `k` 1..16) from the flash hash table at boot/swap while
    keeping legacy embedded-bloom files working via raw `h64`. Extended
    `tools/test_build_blocklist.py` (50/50 passed) and built both `s3` and
    `s3-usb` successfully via PlatformIO.
20. **Accurate FS & PSRAM reporting for blocklist & bloom (2026-12-23)** —
    Fixed `src/main.cpp` `handleStats()` to compute exact `bloomBytesNow = (bloomBits+7)/8`
    for `bloomsz` and format `<1 KB` bloom sizes as bytes rather than `0 KB`.
    Fixed `src/dashboard_html.h` so Overview/Blocklist cards no longer claim
    domains are `in PSRAM` (now `on LittleFS (PSRAM bloom)`), Blocklist meter
    shows `X of Y LittleFS`, and Bloom meter shows `X of Y PSRAM`/`SRAM`.
    Regenerated `dash_check.js` and verified both `s3` and `s3-usb` builds.
21. **Upload reboot root cause #2 (2026-12-23)** — the 30 s WDT relaxation
    was NOT enough: Arduino's `loopTask` feeds the watchdog once per
    `loop()` iteration, and `web.handleClient()` parses an entire upload
    synchronously — the parser's `delay(2)` busy-wait does NOT feed it, so
    any upload lasting >30 s starved the WDT and rebooted (8.7 MB parses
    byte-at-a-time = minutes). Fixes: `esp_task_wdt_reset()` at the top of
    `handleUpload()` (fires per ~1436-byte chunk) and `handleFwUpload()`;
    `fetchBlocklist()` now streams identity-encoded bodies itself via
    `http.getStream()` with per-chunk feeds (chunked/unknown-length still
    uses `writeToStream` — rare for static hosts). NOTE: this core's
    WebServer parses uploads byte-at-a-time (`Parsing.cpp`,
    `HTTP_UPLOAD_BUFLEN`=1436) — uploads are slow by design; the feeds
    keep the device alive, they don't speed it up.
22. **Boot-loop root cause (2026-12-23)** — commit 19's WDT "fix" itself
    caused a deterministic ~44 s reboot loop: `esp_task_wdt_add()` was
    called on loopTask directly, but the Arduino `loopTask` wrapper only
    feeds the watchdog when the core's `loopTaskWDTEnabled` flag is set —
    and ONLY `enableLoopWDT()` sets it (the sketch never called it, so
    loopTask was never watched before). Subscribed-but-never-fed →
    guaranteed panic one timeout after boot. Symptoms: clients/web UI
    drop every ~44 s, RAM-only `authSession` dies → every refresh returns
    to login. Diagnosed via temporary loop-section timing + a monitor
    task (no stall found → loop() was healthy; the feed flag was the
    bug). Fix: subscribe via `enableLoopWDT()` inside the re-init block
    (`src/main.cpp` ~line 4463). Verified: 90 s+ serial soak, zero WDT
    events, dashboard 200. The 30 s timeout + per-chunk feeds from
    change 19 remain valid for genuine long stalls.
23. **Default blocklist switched to the aggressive set (2026-12-23)** —
    `tools/build_blocklist.py` `DEFAULT_SOURCES` is now StevenBlack
    `fakenews-gambling-porn-social` hosts + Hagezi
    `wildcard/ultimate-onlydomains.txt` + the three BaDomain misc lists
    (the docstring's `domains/ultimate.txt` is dead — Hagezi
    restructured; the modern successor is ~295k domains vs the old ~1.5M
    mega-list, so fresh builds land well under the committed
    `tools/blocklist.bin`'s 1.7M — add more `wildcard/*-onlydomains.txt`
    sources to approach old coverage). Merged onto the PSRAM-bloom
    rewrite: `DEFAULT_BLOOM_BITS` stays 0 (firmware builds the bloom from
    flash at boot), and `LITTLEFS_OTA_LIMIT` corrected to ~95% of the
    partition (~1x staging, live list dropped first — the remote's //2
    "dual-copy" value was stale). `tools/blocklist.bin` (8.7 MB, 1.7M
    domains, legacy 128 KB embedded bloom → ~80% FPR, still supported by
    the loader) copied over `data/blocklist.bin` and `docs/blocklist.bin`;
    `docs/blocklist.bin.sig` re-signed (VALID). Workflows need no changes —
    they call the script bare and now emit the aggressive set.
    `partitions.csv` comment updated for 1x staging (~11.5MB ceiling).
    `test_build_blocklist.py`: 50/50. NOTE: device keeps its
    already-uploaded 1.7M list; `data/` only takes effect on next
    `pio run -e s3 -t uploadfs`.
24. **Bloom filter moved out of diagnostics (2026-12-23)** — the bloom
    meter/stats (`bloomV`/`bloomB`/`bloomDiag`) now live in their own
    "Bloom filter" card in the Blocklist & rules grid, directly after the
    Blocklist card (`src/dashboard_html.h`); removed the "Filtering"
    section from Device Diagnostics. IDs unchanged so the existing JS
    works untouched; `dash_check.js` regenerated (identical — no JS
    edits). Both envs build.
25. **Statistics table pivoted per outcome (2026-12-23)** — `qsT` now has
    Domain | Client | Hits columns only. `renderQStats()` explodes each
    `/querystats` entry into one row per non-zero outcome (a domain with
    allowed+failed hits appears twice), sorts rows by hit count desc
    (domain asc tiebreak), and renders the Hits cell as a colored count
    (`QC_CATS`: qc-g allowed / qc-b blocked / qc-w failed / qc-ac
    rewritten) plus a muted outcome label. The All/Allowed/Blocked/
    Failed/Rewritten seg filters now select row category directly;
    `qsInfo` counts rows not domains. `dash_check.js` regenerated,
    brace/paren balance verified, both envs build.
26. **Statistics `Top` filter is now a dropdown (2026-12-23)** — the
    `qsTop` number input became a `<select>` with fixed options
    All/10/25/50/100/250/500 (value 0 = all exploded rows, default).
    `loadQStats()` no longer clamps/rewrites the control; onchange just
    stores `+value` into `qsTop`. `dash_check.js` regenerated, balance
    verified, both envs build.
27. **Bloom filter card moved to Overview (2026-12-23)** — removed from
    the Blocklist & rules grid; now sits in the Overview second-row
    grid between "Queries per minute" and "Device Diagnostics". The
    size meter bar (`#bloomB`) is gone — card is h3 + hint + a
    `devlab` Size row (`#bloomV`) + stats hint (`#bloomDiag`), matching
    the neighboring cards. JS no longer touches `bloomB`; `bloomV` text
    unchanged. `dash_check.js` regenerated, balance verified, both
    envs build.
28. **Indefinite rewrites + query-log filter buttons + header reboot/
    uptime (2026-12-23)** —
    - Rewrites: `expiresUnix == 0` is the never-expires sentinel.
      `rewriteAdd` accepts `m=0` (skips the SNTP gate — no wall-clock
      needed); `rewriteEntryActive`/`rewriteSave`/`rewriteMaintain`/
      `rewriteLoad`/backup import all guard on `expiresUnix`. Stats JSON
      emits `"forever":true`; UI shows "indefinite", excludes forever
      entries from "next expiry", dropdown gained `Indefinite`.
    - Query Log: unchanged — a seg-button result filter + `.factive`
      outlines were tried there, then reverted at user request.
    - Statistics: the `.factive` accent outline was applied instead —
      `#qsTop` gets it whenever a non-All row count is chosen (the
      outcome seg buttons already highlight via `.on`).
    - Header: uptime pill `#pUpT` (`s.uptime` = "Xd Yh Zm") and a Reboot
      ghost button (`/api/reboot`, confirm() first).
    `dash_check.js` regenerated, balance verified, both envs build.
29. **Query Log "Rewritten" result (2026-12-23)** — rewrites were logged
    as `DL_ALLOWED` + reason 6, so `/dnslog` reported them as "allowed".
    `dnsLogResultStr(r, reason)` now returns `"rewritten"` when
    `reason == 6`; the `#dlResult` dropdown gained a Rewritten option and
    all options carry colored fonts (allowed=good-ink, blocked=bad-ink,
    failed=warn-ink, rewritten=accent). Row tag uses `--accent` for
    rewritten; rewritten rows get no Allow/Block quick-action (rewrites
    override both). `dash_check.js` regenerated, balance verified, both
    envs build.
30. **Flush DNS buttons unified on `/api/dnscacheflush` (2026-12-23)** —
    header ghost button (theme → Flush DNS → Reboot → Log out) and the
    Device-page Maintenance "Flush DNS cache" button both POST the new
    endpoint, which clears the blocklist result cache (`cacheClear()`)
    and zeroes the query-retry dedup window. The older
    `/api/cache/flush` route is kept as an alias of the same handler.
    Also fixed an id collision: the header `#reboot` had shadowed the
    Maintenance `#reboot` (dead button) — the latter is now `#devReboot`
    sharing the same handler. Note: the device does not cache upstream
    answers — this flushes *device-side* lookup caches only; client DNS
    caches still need flushing on the clients themselves. Both envs
    build.
31. **Router-level DNS collapse fix — PSRAM bloom + SERVFAIL (2026-12-23)**
    — with the ESP32 as the network's only DNS, the network broke:
    the 1.7M-domain list's embedded 128 KB bloom had ~80% FPR, so ~98%
    of suffix lookups fell through to LittleFS binary searches
    (~20+ flash reads each) -> query latency saturated the CPU -> the
    32-slot `pending[]` table filled -> clients got *silence* on full
    table and on upstream timeout, so block/custom/rewrite all looked
    dead. Fixes:
    - `loadBloomFromBlocklist()` now ALWAYS tries
      `buildPsramBloomFromFlash()` when `numHashes > 0` (PSRAM bloom
      sized ~1% FPR for any list size); embedded bloom is only the
      fallback when PSRAM alloc fails. Verified on device: 2048 KB
      PSRAM bloom, FPR 0.94% (was 128 KB / 80.7%).
    - `Pending` gained `raw[DNS_QSTORE=300]`+`rawLen` storing the
      query prefix; `expirePending()` and the `slot<0` path now answer
      SERVFAIL (`buildServFail()`) instead of dropping silently.
    - WDT feed added per chunk in the bloom build loop.
    Both envs build; flashed and verified (google.com 252 ms upstream,
    block 37 ms, rewrite 8 ms).
32. **Bloom filter is now a stat tile (2026-12-23)** — removed the
    standalone Overview card (and its `#bloomV`/`#bloomDiag`/`#bloomB`
    elements + render code); bloom renders via `tile()` between
    Blocklist and Clients in `#tiles`, same size/design as the other
    tiles: value = size (`2.0 MB`/`off`), sub = `PSRAM|SRAM pre-filter ·
    fpr N.N%` (uses adapted `s.bloomFpr`, not `bloomFprTheory`). The
    per-lookup counters are no longer shown in the UI. `dash_check.js`
    regenerated, balance verified, both envs build.
33. **Query Types page restyle (2026-12-23)** — section renamed "Query
    statistics" → "Query Types"; each `[data-qs]` filter button now gets
    its own pressed color via `.seg button.on[data-qs=*]` rules in the
    `.allowbtn` outline style (`--raised` bg + colored border/text, not
    filled): allowed=green, blocked=red, failed=amber, rewritten=accent,
    All=accent outline. "Top" label → "Show"; `qsInfo` text now reads
    "Show N: …" and sits beside the Show dropdown; "Reset counters" →
    "Reset Counters" moved to the row's right edge via
    `margin-left:auto`. `dash_check.js` regenerated, balance verified,
    both envs build.
34. **YouTube red for UI blocking elements (2026-12-23)** — replaced all
    `--bad` (red) values with `#FF0000` and lightened washes: light theme
    `--bad-wash:#FFF0F0`, dark theme `--bad-wash:#331111`, dark theme
    `--bad-ink:#ff9999` (light theme kept `#990000`). Updated
    `--s-blocked` chart color to `#FF0000` in both theme blocks. All
    other blocking UI (`.is-bad`, `button.blkbtn`, `button.danger`,
    `#toast.bad`, `.badge.solid.is-bad`) now reference these vars.
    `dash_check.js` regenerated, balance verified, both envs build.
35. **Query Log page layout adjustments (2026-12-23)** — section header
    "DNS query log" → "DNS Query Log" (nav already said "Query Log").
    Reordered filter row: text filter, client dropdown, result dropdown,
    UTC selector, date picker (the `<input type=date>` is already the
    browser's native picker — no separate typing box), info hint, then
    Pause and Clear log buttons moved to the right edge via
    `margin-left:auto`. `dash_check.js` regenerated, balance verified,
    both envs build.
36. **Blocklist & Rules page changes (2026-12-23)** — nav label
    "Blocklist & rules" → "Blocklist & Rules", section header updated
    to match. Blocklist card: "Update interval" → "Update Interval",
    "Update now" → "Update Now", "Upload list" → "Upload List". Added
    "Upload Blocklist" heading before the file input. File input now
    accepts `.bin` and `.bin.sig` (signed lists); hint updated to say
    "Accepts both unverified and signed blocklists." Removed "Next
    update" from blocklist info; "Last update" → "Last Update:" with
    dynamic "Never" when empty. Added `.row button.on` CSS rule
    (accent fill) and wired Save/Update Now/Upload List buttons to add
    `.on` during async calls then remove on completion. Blacklist and
    Whitelist: `.chips` changed from flex-wrap to flex-direction:column,
    `.chip` changed from inline-flex 99px pill to flex row with 8px
    border-radius, gaps increased to 6px — rules now stack vertically
    as pill-shaped rows instead of side-by-side pills. `dash_check.js`
    regenerated, balance verified, both envs build.
37. **Clients page layout updates (2026-12-23)** — renamed clients
    show name on top, IP on bottom when a name is set (previously IP
    with name below). MAC address now uppercased via `.toUpperCase()`.
    Rename and Ban buttons pushed to the right edge of the Actions cell
    via `justify-content:flex-end;margin-left:auto`. Query-log client
    dropdown and client column also updated to show name-first when
    available, and MAC uppercased. Filter now matches client names too.
    `dash_check.js` regenerated, balance verified, both envs build.
38. **Settings → Network page, Device page moves, Wi-Fi popup (2026-12-23)** —
    nav "Settings" → "Network", section header updated. Wi-Fi radio
    (renamed "Signal Strength") and Scheduled reboot (renamed "Scheduled
    Reboot") moved from Network/Settings to Device page in their own
    cards with dedicated forms (`txCfg`, `rbCfg`) and save buttons.
    Network page: "Join a Wi-Fi network" → "Wi-Fi" with simplified
    "Scan Wi-Fi" button that opens an in-UI dialog (`#wfDlg`) showing
    scanned networks and handling the full connect flow (scan, select,
    password, connect) inside the popup instead of inline. Network
    addressing (DHCP/static IP) remains on Network page. `dash_check.js`
    regenerated, balance verified, both envs build.
39. **Static IP ghost values (2026-12-23)** — when a static IP is set,
    the IP/gateway/mask/DNS fields now show the current values as
    `placeholder` (ghost text) instead of pre-filling the input. On submit,
    any empty field falls back to its placeholder value, so users can
    change only what they need without re-entering everything.
    `dash_check.js` regenerated, balance verified, both envs build.
40. **Header button fills and colors (2026-12-23)** — Flush DNS, Reboot,
    and Log Out (renamed from "Log out") now have filled styles with colored
    backgrounds instead of ghost: Flush DNS blue (`--accent`), Reboot
    amber (`--warn`), Log Out red (`--bad`). Theme button remains ghost.
    `dash_check.js` regenerated, balance verified, both envs build.
41. **Documentation updates (2026-12-23)** — README.md updated to reflect
    current dashboard structure (Network page, Device page additions),
    AGENTS.md added project overview section and verification conventions.
    docs/index.html corrected blocklist domain count to ~1.7M (was ~140k).
42. **Scan Wi-Fi card moved inline into Network page (2026-12-24)** —
    `#wfDlg` lacked modal overlay CSS so it rendered at the bottom of
    every dashboard page. Removed the bottom `#wfDlg` block and moved its
    scan button, status text, network results table, and SSID/password
    connect form directly inside the "Join a Wi-Fi network" card on the
    Network (`#settings`) page in `src/dashboard_html.h`. Removed dead
    `#wfOpen` / `#wfDlgCancel` JS handlers (kept existing `wfDlg*` IDs and
    `wfScan`/`wfShow` flow). `dash_check.js` regenerated, brace/paren
    balance verified, both envs build.
43. **Header action text contrast (2026-12-24)** — replaced
    theme-dependent inline text colors on Flush DNS, Reboot, and Log Out
    with explicit fixed classes: bold white text on blue/red and bold dark
    text on amber. This keeps labels readable in both light and dark
    dashboard themes; updated `src/dashboard_html.h`.
44. **Header button typography alignment (2026-12-24)** — removed the
    extra bold-only header weight so Flush DNS, Reboot, and Log Out use
    the dashboard's standard 500 button weight while retaining the same
    padding, height, and inherited font as all other UI buttons.
45. **Wi-Fi scan workflow modal (2026-12-24)** — moved the scan/status,
    network results, SSID/password form, and Connect/Cancel controls back
    into an in-dashboard `#wfDlg` popup, matching the client rename dialog
    behavior. The Network (`#settings`) page now contains only the
    "Scan Wi-Fi" launch button. Opening the popup starts or refreshes the
    async scan; Cancel, backdrop click, and Escape close it and stop polling.
46. **Network cards side-by-side (2026-12-24)** — placed the Upstream DNS
    and Join a Wi-Fi network cards in the same responsive grid, renamed the
    resolver card "Upstream DNS Resolver", and changed it from a fieldset
    to the same `.card` + `h3` style. Kept `#cfg` as the DNS settings form
    so existing loading, save, and resolver-selection behavior is unchanged.
47. **Custom rules and rewrite reliability (2026-12-24)** — made blacklist
    and whitelist lookups confirm the full domain after sorted-hash lookup,
    preventing 40-bit collisions from applying another rule. Made rule
    writes atomic and rollback in-memory changes when persistence fails;
    API now reports duplicate/missing/full/storage failures instead of
    success-shaped responses. Rule loading validates and deduplicates
    persisted entries. Rewrite loading now rejects malformed expiry fields,
    duplicate record kinds, and alias/address conflicts. Added host tests
    for collision-safe lookup and parent-suffix boundaries. Both firmware
    envs built; flashed COM4; live DNS/API checks passed for blacklist add,
    duplicate, suffix match/removal, whitelist override, A/AAAA/CNAME,
    persistence across reboot, wildcard specificity, exact precedence,
    alias-loop/conflict rejection, and cleanup. Native `pio test` could not
    run because this Windows host has no GCC/G++ compiler installed.
48. **DNS Query Log heading and toolbar layout (2026-12-24)** — moved the
    live entry count into a bracketed label beside the Query Log title.
    Kept all filter controls in a left-aligned single-row group and moved
    Pause/Resume and Clear log into a right-aligned action group on that row.
    The toolbar remains non-wrapping and scrolls horizontally when the
    viewport cannot fit all controls.
49. **DHCP lease table + controls (2026-12-24)** — Settings → Network
    addressing now shows a router-style lease table when the DHCP server
    is on: Device (alias name over DHCP hostname), IP, MAC, lease time
    left, Renew/Release actions. Firmware: `DhcpLease` gained
    `hostname[33]`; new `dhcpLeaseSlot()`/`dhcpHostClean()` helpers;
    `GET /dhcp/leases` and `POST /dhcp/lease` (`op=release|renew`,
    mac or ip). REQUEST now actually renews the 24 h expiry (previously
    only DISCOVER created/kept leases). Verified: `dash_check.js`
    regenerated, brace/paren balance clean, both `s3`/`s3-usb` envs
    build. Not flashed (device offline).
50. **DHCP pool range + static leases (2026-12-24)** — completed the
    router-style control set. Pool start/end (last octets) configurable
    via `POST /dhcp/pool` + two inputs in the DHCP card; static lease
    reservations (MAC→IP, max 16) via `POST /dhcp/reserve|unreserve`,
    Reserve button per lease row, "static" rows for offline reservations,
    Unreserve replaces Release on reserved leases. `assignDhcpIP` checks
    reservations first (`dhcpResIp`/`dhcpIpFree`/`dhcpMacFromStr` helpers);
    `/dhcp.cfg` extended to `pool=`/`r=` lines (backward compatible).
    Verified: `dash_check.js` regenerated, balance clean, both envs build.
51. **Sidebar navigation + responsive layout (2026-12-24)** — replaced
    top horizontal tabs with fixed sidebar navigation (200px width,
    sticky below header). Active link uses accent fill background.
    Mobile (<768px): sidebar collapses to horizontal scrollable row
    below header. Main content uses `min-height: calc(100vh - 64px)`
    to ensure sidebar reaches viewport bottom on all pages.
    `showSec()` updated to query `nav.sidebar a` instead of `nav.tabs a`.
    Verified: `dash_check.js` regenerated, brace/paren balance clean,
    both envs build, flashed to COM4.
52. **Mobile-responsive UI refinements (2026-12-24)** — added comprehensive
    responsive breakpoints for all dashboard pages: tiles grid (auto-fit
    150px min), hero section (stack on mobile), tables (horizontal scroll
    on overflow), filter rows (wrap and stack controls), cards (full width
    on mobile), sidebar (horizontal scroll), header pills (wrap), form
    inputs (full width on mobile), buttons (touch-friendly sizes),
    typography (responsive scaling). Media queries at 768px and 480px
    breakpoints ensure proper mobile/tablet layout. Verified: both envs
    build, `dash_check.js` regenerated.
    Not flashed.
53. **Mobile layout spacing & proportions (2026-12-24)** — refined mobile
    breakpoints for better proportions across all pages:
    - **768px**: reduced main padding to 10px/12px, card padding 12px/14px,
      tiles gap 8px with smaller values (20px), hero 32px with tighter gaps,
      buttons/inputs 32px min-height, tables 12px font min-width 550px,
      form fields 12px, consistent 8px gaps in rows
    - **480px**: tiles 1-column, hero 26px, buttons/inputs 30px min-height,
      main padding 8px/10px, cards 10px/12px, typography h2 14px/h3 12px,
      tables min-width 500px with tighter cell padding
    - Removed page-specific overrides in favor of consistent global rules
    Verified: `dash_check.js` regenerated, brace/paren balance clean,
    both envs build, flashed to COM4.
54. **Black-screen fix (2026-12-24)** — `fmtLeft` had `Math.max(0,|0 s)`
    (meant `s|0`): a JS syntax error that killed the whole dashboard
    `<script>` → black page. Brace/paren balance passed; caught only by
    esprima parse. §3 now documents the esprima check as mandatory.
    Verified: both firmware envs build; esprima parses `dash_check.js`;
    flashed `s3` on COM4, live dashboard served the fixed source, and the
    Device page rendered after login.
55. **Overview chart → Top queries (2026-12-24)** — replaced the
    per-minute rate chart card (beside "How queries were answered") with
    a Pi-hole-style "Top queries" card: top 10 domains by total hits
    (a+b+f+w) from `/querystats`, horizontal accent bars + counts,
    per-outcome breakdown on hover (`title`). Removed `drawChart`,
    `chartPts`, qChart/qLegend markup and its key/resize handlers;
    `rates()`/`spark()` stay (tile sparklines + per-min tile values).
    `loadTopQ()` polls on the 3 s overview hook + tab switch. Helpers
    `key`/`timeTicks`/`niceMax`/`hhmm` and `.chart`/`.legend`/`#tip` CSS
    are now unused but left in place. Verified: esprima OK, both envs
    build. Not flashed.
56. **Sidebar visible on login screen (2026-12-24)** — the sidebar nav
    commits added `.sidebar` markup but the auth-visibility rule only
    hid `.top`/`main`/`#login`; on desktop the nav rendered beside/below
    the login card and flashed during `data-auth=wait`. Added `.sidebar`
    to both `wait` and `out` hide selectors. CSS-only change; esprima
    unaffected. Also renumbered changelog entries 51/52 → 54/55 (collision
    with the mobile-layout entries). `.gitignore` reverted to the old
    5-line version a fifth time — restored from HEAD again.
57. **UI check tool + mobile layout fixes (2026-12-24)** — committed
    `tools/ui_check.py` (Playwright mock-API checker: 8 pages × 6
    viewports × 2 themes, layout assertions + screenshots to
    `ui-shots/` — now gitignored). First run: 185 failures → 85 after
    fixes. Fixed: hamburger overlapping `.brand` (`.brand` margin-left
    on ≤768px), sidebar stopping short of viewport bottom (`top`/`height`
    85px→62px to match real header height — the old values left zero
    sticky travel so `top` never engaged), and px `flex-basis` values
    becoming heights in mobile column layout (`.fld`, `#dlSug`,
    `#dlCombo`, `#cFilter` → `flex:…auto!important` ≤768px). Remaining
    85 findings are deliberate-compact-design tradeoffs: touch targets
    <44px, input fonts <16px (iOS focus zoom), tables scrolling
    horizontally in `.tw`. Run: `pip install playwright && python -m
    playwright install chromium && python tools/ui_check.py`.
58. **Query Log mobile filter rows (2026-12-24)** — ≤768px `.dlfilters`
    switched from single-column stack to `flex-wrap` rows: row 1 =
    domain filter + All-clients combo (50/50), row 2 = All-results
    select full width, row 3 = UTC offset + date picker (50/50).
    Removed the `width:100%`/`flex:…!important` reset for `#dlSug`/
    `#dlCombo` (only needed while `.dlfilters` was column); `#cFilter`
    keeps its reset. `dash_check.js` regenerated, esprima OK, both envs
    build.
59. **Async blocklist update + littlefs exclusivity (2026-12-25)** —
    `fetchBlocklist()` ran synchronously inside the web handler on
    loopTask: TLS/GET stalls could trip the 30 s task watchdog → reboot,
    and loop() stayed blocked for minutes so DNS died network-wide.
    Split it: `requestBlocklistUpdate()` (loopTask) validates, drops the
    live list via `beginBlocklistSwap()`, and spawns `blFetchTask`
    (core 0, 16 KB stack) running `fetchBlocklistNet()` — network-only,
    writes just `/blocklist.new(.sig)`, reports `blDlBytes`/`blDlTotal`.
    `loop()` sees `blDlDone` → `finishBlocklistUpdate()` runs the
    WDT-fed `commitNewBlocklist()` on loopTask. `updateStatus` shows
    "downloading blocklist... N%" (throttled 2 s).
    **littlefs is NOT thread-safe** — the task's writes raced loopTask's
    LittleFS ops and panicked (`IntegerDivideByZero` in `lfs_alloc`,
    decoded via addr2line on firmware.elf). While `blUpdateBusy`, loopTask
    does ZERO LittleFS work: all 42 standard `checkToken` endpoints +
    `handleBackupCfg` return 409, blocklist/restore uploads refuse
    (`upBlocked`/`rstBlocked`), `qdFlush`, `rewriteMaintain`→`rewriteSave`,
    `updateFsUsageCache`, `connectWiFi`'s `/wifi.cfg` read, and scheduled
    reboot are all gated. DNS lookups skip the blocklist (`numHashes=0`).
    **`beginBlocklistSwap` bug**: `LittleFS.remove(BLOCKLIST_PATH)` failed
    silently on the open File ("Has open FD") so the live list was never
    dropped → ~2× staging on an ~11.9 MB partition → full FS. Now closes
    `blocklist` first. Verified live: 8.75 MB download → sig verified →
    `ok: 1725194 domains, signed`, no reboot, DNS stayed up. Both envs
    build; flashed to COM4.
60. **Raw blocklist upload task (2026-10-17)** — manual `.bin` upload
    still died: WebServer's multipart parser reads the body ONE BYTE PER
    CALL inside a single `handleClient()` (`_uploadReadByte` + boundary
    check). 8.75 MB ≈ 8.75M iterations → >100 s with loop() fully blocked
    → browser/proxy timeout = "lost connection"; a >30 s socket stall in
    its `delay(2)` busy-wait trips the task watchdog → reboot. Serial log
    showed `[ota] aborted` ~104 s in, then auto-update refetched.
    Fix mirrors the remote path: `POST /api/blocklist/uploadstart`
    (checkToken) → `requestBlocklistUpload()` drops the live list via
    `beginBlocklistSwap()` and spawns `blUpTask` ("blup", core 0,
    10 KB stack) — a tiny HTTP server on **port 8081** that `read()`s
    4 KB chunks (WiFi-speed). Routes: `POST /bin` → `/blocklist.new`,
    `POST /sig` → `/blocklist.new.sig` (optional, 8 s idle window after
    .bin). Auth via `X-CSRF-Token` header or `?t=`; minimal CORS
    (OPTIONS→204, `Access-Control-Allow-Origin: *`). 30 s socket-stall
    abort, 3 min server cap, progress via `blDlBytes`/`blDlTotal`
    (`blDlUpload` switches status to "uploading"). On finish sets
    `blDlDone`/`blDlOk` → `finishBlocklistUpdate()` commits identically
    to remote. While `blUpdateBusy` the old multipart
    `/api/blocklist/upload` is also refused (409) so it can't race.
    Dashboard: `blFile` input gained `multiple` (select .bin+.sig
    together); `blUpload` onclick now calls uploadstart then raw-fetches
    each file to `:8081` (const `BLUP_PORT=8081`). **CORS fix**: first
    cut only sent `Access-Control-Allow-Origin` — the browser's
    preflight also needs `Access-Control-Allow-Headers:
    X-CSRF-Token, Content-Type` + `Access-Control-Allow-Methods:
    POST, OPTIONS` on every response or fetch fails ("failed to
    fetch"). Also logs each request line; `finishBlocklistUpdate`
    log prefix is `[upload]` vs `[remote]` via `blDlUpload`.
    **Verified live**: OPTIONS+POST /bin → staged → commit
    `ok: 1725194 domains, UNVERIFIED` (no .sig sent), no reboot,
    DNS stayed up. `s3`/`s3-usb` build, `dash_check.js` regenerated
    + esprima OK; flashed to COM4.
61. **Unified button design, motion, and semantic hover fills (2026-12-25)** —
    Matched all UI buttons to the `Add rewrite` (`button.primary`)
    typography/design language (`font-weight:600`, `letter-spacing:.01em`,
    `border-radius:8px`, `padding:8px 13px`, `min-height:36px`; removed
    `font-weight:500` override on `.header-action` and dropped `.ghost`
    from `#dhcpBtn`, `#dhcpPoolBtn`, `#sigReq`, `#rnCancel`, `#wfDlgCancel`,
    and rewrite `Remove` so they share the same boxed style). Added smooth
    transitions, hover lift/brightness/shadow, and active press feedback
    (`scale(.97)`) on all enabled buttons (disabled resets them;
    `prefers-reduced-motion:reduce` disables motion). Added semantic hover
    fill colors (`--good`/`--accent`/`--warn`/`--bad`) via `.hv-good`,
    `.hv-accent`, `.hv-warn`, `.hv-bad`, existing semantic classes
    (`danger`, `warn`, `blkbtn`, `allowbtn`, `[data-qs]`, `[data-pause]`,
    `.chip button`), and neutral button IDs (`#blSave`/`#dhcpPoolBtn`/
    `#dhcpBtn`/`#pSave` green; `#blNow`/`#blUpload`/`#upCheck`/`#fwUpload`/
    `#imp`/`#flush`/`#sipOff`/`#sigReq` blue; `#devReboot` amber).
    `dash_check.js` regenerated, balance clean, both envs build.
62. **Fix partial `POST /api/config` validation (2026-12-25)** —
    Splitting the dashboard settings into separate `#cfg` (DNS resolver),
    `#txCfg` (signal strength), and `#rbCfg` (scheduled reboot) forms
    broke saves because `POST /api/config` in `src/main.cpp` always
    validated `dns_mode`, `txpower`, and `wifips` even when absent
    ("invalid transmit power" on DNS save; "invalid DNS mode" on signal
    and reboot saves). Guarded each group with `web.hasArg(...)`,
    validated all present fields before mutating state (including
    `rb_mode`/`rb_day`/`rb_time`), and only applied/saved the groups
    included in the request. Both `s3` and `s3-usb` envs build.
63. **Center-align Query Log, Statistics, and Clients tables (2026-12-25)** —
    Added CSS rules in `src/dashboard_html.h` to center-align all `th`/`td`
    cells in `#dlT`, `#qsT`, and `#clientT` (overriding `.n` right-align)
    and centered `#clientT .mini` share bars with `margin:0 auto`. Updated
    action flex containers in `renderDnsLog()` and `renderClients()` to
    `justify-content:center` (removed `margin-left:auto` on Clients).
    `dash_check.js` regenerated, balance clean, both envs build.
64. **Statistics Type column, Query Log UTC prefix, Clients table tweaks (2026-12-25)** —
    Added `uint16_t qtype` to `BlockStatEnt` (`src/main.cpp`), keyed and
    updated `statOutcome()` + all 6 call sites by `qtype`, bumped
    `QD_MAGIC` from `QD3` to `QD4`, and emitted `q` in `/querystats`.
    In `src/dashboard_html.h`: added `Type` column after `Domain` in
    `#qsT` using `qtypeName()`, moved `UTC` label inside `#tzOff`
    option text, left-aligned `#clientT` Share bar by dropping
    `margin:0 auto`, and titled the Clients action column `Action`
    (uppercased and centered). `dash_check.js` regenerated, balance
    clean, both envs build.
65. **Optimize data table column widths and spacing (2026-12-25)** —
    In `src/dashboard_html.h`, set `table-layout:fixed` with explicit
    balanced column proportions, `min-width` for horizontal scroll safety,
    `10px 12px` cell padding (`11px` headers), `line-height:1.4`, row
    hover highlight (`--raised`), `overflow-wrap:anywhere` on domain
    columns, `tabular-nums` on count columns, and `nowrap` on
    date/client/type/result/reason/action cells across `#dlT` (Query
    Log), `#qsT` (Statistics), and `#clientT` (Clients). Both envs build;
    flashed `s3` to COM4.
66. **Re-optimize Query Log table column proportions (2026-12-25)** —
    Replaced `#dlT`'s rigid px widths (`700px` fixed leaving `Domain`
    squeezed) with proportional percentages (`13/15/29/7/10/11/15`,
    `min-width:820px`), `padding:9px 10px`, ellipsis truncation on
    `Client` (`td:nth-child(2)` and inner `div`s) so long names never
    bleed into `Domain`, and compact row action buttons (`5px 10px`,
    `min-height:30px`, `12.5px`). Both envs build; flashed `s3` to COM4.
67. **Fix Action column vertical/row misalignment (2026-12-25)** —
    `renderDnsLog()` and `renderClients()` set `display:flex` directly on
    the Action `<td>`, breaking `table-cell` height/border/vertical-align.
    Kept `<td>` as a real table cell and placed buttons inside an inner
    centered flex `<div>` (`flex-wrap:nowrap;align-items:center`).
    `dash_check.js` regenerated, balance clean, both envs build; flashed
    `s3` to COM4.
68. **Fix password reveal (`.pweye`) alignment on mobile and login (2026-12-25)** —
    On mobile (`<=768px`), `.row button{width:100%}` stretched `.pweye`
    across the Wi-Fi password input in `#wfDlgForm`, and global mobile
    `button` sizing plus `#loginForm button{min-height:44px}` inflated
    `.pweye` on the login form. Global `button:hover` / `:active`
    transforms also overrode `.pweye`'s `translateY(-50%)`, shifting the
    icon vertically on interaction. Scoped `.row button:not(.pweye)` and
    `#loginForm>button`, protected `.pweye` width/height/padding, added
    `width:100%` on `.pwwrap` + `justify-content:center;line-height:0` on
    `.pweye`, and preserved `translateY(-50%)` on `.pweye` hover/active.
    Both envs build; flashed `s3` to COM4.
69. **Header clustering and Overview cleanup (2026-12-25)** — moved the
    brand and DNS/IP pills into left header clusters, date/time and header
    actions into right clusters, changed `pBlock` to `IP - <address>`, removed
    `pUpT`, removed the Upstream DNS heading/card from Overview, and added
    render guards for the removed table. Updated header/sidebar offsets and
    mobile behavior. `dash_check.js` regenerated with balanced braces,
    parens and brackets; both `s3` and `s3-usb` envs build successfully.
    Flashed `s3` to COM4; device booted, Wi-Fi connected at `10.46.79.51`,
    dashboard returned HTTP 200 and `/api/stats` returned auth-required.
70. **Header and Overview polish (2026-12-25)** — centered left/right header
    pill stacks, swapped time above date, made pills state-colored, removed
    the DNS dot, changed IP separator to `·`, removed uptime from hero
    subtitle, renamed Overview card headings, removed selected hint text,
    changed DNS log count brackets to parentheses, and made Clear log YouTube
    red. `dash_check.js` regenerated; both firmware envs validated and flash
    to COM4 completed; dashboard returned HTTP 200 after reboot.
71. **Header control and filter polish (2026-12-25)** — left pills now use
    YouTube-red/green state fills with white text, time pill is neutral like
    date, header/clear-log controls match toolbar button sizing and interactions,
    theme button is 36 px, timezone filter shows a closed UTC-offset label while
    native options retain city names, date filter is compacted, and block/ban
    text uses YouTube red via `--bad-ink` and `#FF0000`. Both envs build,
    dashboard JS balance clean, flashed to COM4, and HTTP returned 200 after
    reboot.
72. **Offline banner cleanup (2026-12-25)** — removed the left solid border
    from `#offline.banner`, centered the banner contents and text. Regenerated
    `dash_check.js`, both envs build, flashed `s3` to COM4, HTTP 200 after reboot.
73. **Dashboard documentation refresh (2026-12-25)** — updated README dashboard
    overview/query-log descriptions and corrected the dashboard architecture
    and header-pill notes in this handoff to match current UI behavior.
74. **Sidebar brand and status placement (2026-12-25)** — in
    `src/dashboard_html.h`, moved the brand and device/upstream status pills
    from the top header to the top of the sidebar, leaving date/time and header
    actions in the top bar. The mobile sidebar's existing off-canvas behavior
    now also hides the brand/status group until the sidebar opens. Verified
    desktop/mobile preview, JavaScript syntax, and both firmware builds.
75. **Sidebar top alignment (2026-12-25)** — in `src/dashboard_html.h`, moved
    the desktop sidebar to the viewport top and layered it above the sticky
    header. Kept the mobile slide-in positioning unchanged. Verified preview
    layout and both firmware builds.
76. **Mobile header and sidebar spacing (2026-12-25)** — in
    `src/dashboard_html.h`, restored the date/time pills in a dedicated mobile
    header row and moved the mobile sidebar brand/status group to the top,
    clear of the hamburger. Verified mobile preview and both firmware builds.
77. **Mobile date/time pill alignment (2026-12-25)** — in
    `src/dashboard_html.h`, stacked the mobile date/time pills left of the
    theme toggle to match desktop and wrapped header actions on narrow screens.

## 5. Conventions & rules

- `AGENTS.md`: **never push to GitHub unless explicitly asked**; **no
  `Co-Authored-By` trailer** — plain commit messages only.
- Match existing code style: compact one-liners in dashboard JS, `el()`
  helper, no new comments unless needed.
- Secrets live only in `src/secrets.h` (gitignored template →
  `secrets.example.h` is the committed copy).
- Verify dashboard edits: regenerate `dash_check.js`, check brace/paren
  balance, build **both** envs, flash `s3` to COM3.
- Device may sit in captive-portal mode (`S3AdBlock-Setup` @
  192.168.4.1) when its saved Wi-Fi is gone — flash still works; HTTP
  verification needs the portal flow or restored Wi-Fi.

## 6. Known gaps / future work

- **DoT/DoH encrypted upstream DNS** — fully spec'd, not implemented:
  extend `pending[]` w/ transport field, `pollDot()`/`pollDoh()` pumps,
  one TLS session at a time (~50 KB heap), cascade DoT→DoH→UDP,
  root-CA bundle via `setCACert`, `encstate` in stats.json so the UI can
  honestly report plain-vs-encrypted. Phase 1 = DoT only.
- Heap is the binding constraint for TLS (~118 KB free; mbedTLS record
  buffers fixed at 16 KB each in Arduino core).
- Serial0 (UART bridge) produces no output in some setups — don't rely
  on it for debugging; HTTP endpoints are authoritative.
