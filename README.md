# ESP32-S3 AdBlocker (N16R8)

A **Pi-hole-style DNS ad-blocker** for the **ESP32-S3 (N16R8)** — 16 MB flash, 8 MB octal PSRAM.

The device is a network-wide DNS server (UDP + TCP :53) that answers queries itself: domains on the
blocklist get sinkholed, rewrites get answered locally, and everything else is forwarded to your chosen
upstream resolver. A full web dashboard handles rules, clients, stats and device settings; a captive
portal handles first-boot Wi-Fi setup.

## Features

**Blocking**
- Signed domain blocklist (aggressive set: StevenBlack fakenews-gambling-porn-social + Hagezi
  ultimate — ~1.7M domains in the committed build) stored as sorted
  40-bit hashes in flash, binary-searched, fronted by a Bloom filter in PSRAM so most queries never
  touch flash
- Custom block/allow rules, per-client bans, persistent MAC/IP client aliases with friendly names
- Optional built-in DHCP server — hands out the S3 as DNS for plug-and-play networks, with a
  router-style lease table (renew/release), configurable pool range, and static MAC→IP reservations
- AAAA sinkhole for blocked IPv6 queries

**Rewrites**
- Answer a domain with your own IPv4/IPv6 (A/AAAA) or alias it to another domain (CNAME)
- TTL ≤ 30 s, expiry-aware, survives reboot; requires SNTP sync

**Dashboard** (`http://s3adblock.local`, HTTP Basic Auth + CSRF + brute-force brake)
- Header status: device IP, upstream resolver, date and time; Overview shows live stats,
  blocked-query hero, and pause/resume blocking controls
- Query Log: per-query table with client combobox (search by IP/name/MAC), suggestive domain/IP
  search, result/date filters, UTC-offset selector (city names shown in its choices), pause/clear,
  per-row Allow/Block actions
- Statistics: per-domain allowed/blocked/failed/rewritten counts, Show-N filter, color-coded per-outcome rows
- Blocklist & Rules, Rewrites, Clients (rename/ban), Network (Wi-Fi popup, static IP, DHCP lease
  table with pool config + reservations, upstream DNS
  presets, backup/restore), Device (Signal Strength, Scheduled Reboot, firmware update check, OTA,
  factory reset)
- Named upstream DNS presets: Cloudflare (+Family/Malware), Google, AdGuard (+Family), Quad9,
  OpenDNS, Mullvad, Router, Custom — all plain UDP :53

**Firmware**
- Async upstream forwarding (32 concurrent queries), TCP DNS support, UDP-retry dedup
- Dual OTA slots, ArduinoOTA with derived password, manual GitHub-release update check
- JSON config backup/restore (secrets excluded, validated, staged writes)
- BOOT-button (GPIO0, 5 s hold) Wi-Fi + credential reset → captive portal
- TX-power selection 2–19.5 dBm, Wi-Fi power-save toggle, static IP option
- Scheduled reboot (daily/weekly) via Device page

## Hardware

- **ESP32-S3-WROOM-1-N16R8** (or DevKitC-1 style board using it): 16 MB QIO flash + 8 MB **octal** PSRAM
- Not N16R2/N16R4 (quad PSRAM): set `board_build.arduino.memory_type = qio_qspi` in `platformio.ini`
- **GPIO35/36/37 are used by the octal PSRAM/flash — don't wire anything to them**
- Stable 5 V power recommended

### Which USB port?

| Port label | Connects to | Use for |
|---|---|---|
| `UART` / `COM` | CH340/CP210x → UART0 | Flashing + serial log, env `s3` (default) |
| `USB` | S3 native USB | Flashing; serial log only with env `s3-usb` |

## Installation

### Web flasher (Chrome/Edge)

`docs/` hosts an ESP Web Tools page — enable **GitHub Pages** (Settings → Pages → Deploy from branch,
`/docs`) and flash bootloader + partitions + firmware + blocklist in one click. After a release, copy
the binaries from the release assets into `docs/`.

### esptool

```bash
pip install esptool
esptool.py --chip esp32s3 --port COM3 --baud 921600 write_flash 0x0 full-flash.bin
```

Or the individual files at offsets `0x0` (bootloader), `0x8000` (partitions), `0x10000` (firmware),
`0x410000` (blocklist-fs).

### Build from source

```bash
pip install platformio
git clone https://github.com/HatesBeingSocial/ESP32-S3-N16R8-AdBlocker.git
cd ESP32-S3-N16R8-AdBlocker
cp src/secrets.example.h src/secrets.h     # optional; captive portal works without it
mkdir -p data
python3 tools/build_blocklist.py data/blocklist.bin
pio run -e s3 -t upload                    # firmware (use -e s3-usb for native-USB console)
pio run -e s3 -t uploadfs                  # blocklist filesystem (~12 MB, takes a while)
pio device monitor
```

`pio test -e native` runs the host-side unit tests for `src/qol_util.h`.

### First boot

1. Serial log should show `[mem] heap:…k psram:yes` — `psram:NO` means wrong board/memory type
2. Connect to the **`S3AdBlock-Setup`** captive portal (`192.168.4.1`), pick your Wi-Fi, enter password
3. Open `http://s3adblock.local` (or the IP from serial), sign in **`admin` / `admin`**, change it
   immediately in Settings
4. Point clients at the S3's IP as DNS, or enable the built-in DHCP server

## Blocklist updates & signing

- Default remote-update URL: this repo's GitHub Pages feed
  (`docs/blocklist.bin`), rebuilt on every release and weekly by `sync-pages.yml`
- `src/blocklist_pubkey.h` holds the ECDSA P-256 public key for signature verification;
  `tools/sign_blocklist.py` does `gen`/`sign`/`verify`
- Unsigned feeds are accepted as **UNVERIFIED** unless *require signed* is enabled in the dashboard
- To publish your own feed: generate a keypair, replace `blocklist_pubkey.h`, set the update URL

## Repository layout

| Path | Contents |
|---|---|
| `src/main.cpp` | Firmware: DNS server, blocklist engine, web server, all endpoints |
| `src/dashboard_html.h` | Dashboard HTML/CSS/JS (single inline page) |
| `src/aliases.*`, `src/qol_util.h` | Client aliases; pure helpers (+ host tests) |
| `tools/` | Blocklist builder + signer (`*.py`) |
| `data/` | LittleFS content (blocklist.bin) |
| `docs/` | GitHub Pages site + web flasher |
| `.github/workflows/` | CI (`ci.yml`), release (`release.yml`), Pages sync (`sync-pages.yml`) |
| `AGENTS_COLLAB.md` | Agent handoff doc — architecture notes + full change log |
| `AGENTS.md` | Repository workflow and safety rules |

## Credits & license

MIT — see [LICENSE](LICENSE). Inspired by and derived from
[s60sc/ESP32_AdBlocker](https://github.com/s60sc/ESP32_AdBlocker) (itself a port of the ESP32-C3
AdBlocker project); the blocklist tooling derives from StevenBlack/Hagezi community lists.
