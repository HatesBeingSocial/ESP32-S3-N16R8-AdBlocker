# ESP32-S3-AdBlocker

A **Pi-hole-style DNS ad-blocker** for the **ESP32-S3 (N16R8)** — 16 MB flash, 8 MB octal PSRAM.

This is a port of the ESP32-C3 AdBlocker project.
The core design is unchanged: the blocklist is stored as **sorted 40-bit hashes in flash** and binary-searched,
with a **Bloom filter in RAM** in front so most queries never touch flash. Async upstream forwarding, TCP DNS,
AAAA sinkhole, dashboard auth + CSRF, signed blocklist updates, captive-portal WiFi setup and the optional DHCP
server all carry over.

> **Status: not yet tested on hardware.** The port was done without access to an S3 board or a PlatformIO
> toolchain. The Bloom-filter math was verified against the Python builder, and the Python tests pass, but the
> firmware itself has not been compiled or run by the person who wrote the port. Please report build or boot
> problems.

## What changed from the C3 version

| Area | C3 version | S3 N16R8 port |
| --- | --- | --- |
| Board / chip | `esp32-c3-devkitm-1`, 4 MB flash, no PSRAM | `esp32-s3-devkitc-1`, **16 MB QIO flash + 8 MB OPI PSRAM** (`qio_opi`) |
| Partitions | 2 × 1.375 MB app + 1.375 MB LittleFS | 2 × **2 MB** app + **~11.9 MB** LittleFS |
| Single-app variant | `c3-single` (no OTA rollback) | Removed — no need with 16 MB |
| Max OTA-updatable list | ~115–120k domains | **~1M domains** (file ≤ ~5.9 MB, live + staging) |
| Max list via USB `uploadfs` | ~540k | ~2M+ (single copy ≤ ~11.9 MB) |
| Bloom filter | 128 KB in internal RAM | Internal SRAM if ≤ 192 KB, otherwise **PSRAM** (1–2 MB filters) |
| BOOT button | GPIO9, hold at power-on | **GPIO0, hold 5 s while running** (see below) |
| Default TX power | 8.5 dBm (SuperMini quirks) | **15 dBm** (still selectable 2–19.5 dBm) |
| Dashboard login | username `admin`, random password printed on serial | **`admin` / `admin`** by default, changeable in the web UI (*Dashboard Login* panel) |
| Serial console | USB-Serial-JTAG | UART0 bridge (`s3`) **or** native USB (`s3-usb`) |
| Hostname / AP | `c3adblock.local`, `C3AdBlock-Setup` | `s3adblock.local`, `S3AdBlock-Setup` |

Also fixed while porting (affects any Bloom size that is not a power of two): the firmware computed Bloom bit
positions with 32-bit wraparound while `tools/build_blocklist.py` uses unbounded integers. For non-power-of-two
sizes about 90 % of lookups landed on different bits than the builder had set, so blocked domains would be let
through. The firmware now uses a 64-bit intermediate; results for power-of-two sizes (including the default
128 KB) are unchanged, and the new math was checked against the builder.

Also fixed during testing: the device's **own** DNS lookups (firmware-update check, blocklist fetch, OTA,
mDNS) now follow the configured upstream resolver instead of whatever the DHCP server hands out. Some
gateways — notably the Windows mobile hotspot — provide a DNS proxy that never answers, which silently
broke those features while client DNS kept working. Custom-blocked domains added from the dashboard are
now honoured even when they are not in the blocklist's Bloom filter (previously they were only checked
behind the Bloom pre-filter and could be ignored). And `/setupdate` now rejects URLs pointing at the
device's own LAN IP or `s3adblock.local`, not just `localhost`/`127.x`.

## Hardware

- **ESP32-S3-WROOM-1-N16R8** (or a DevKitC-1 style board using it). 16 MB flash + 8 MB **octal** PSRAM.
- Not an N16R2 / N16R4 (those have *quad* PSRAM): change `board_build.arduino.memory_type` to `qio_qspi`
  in `platformio.ini`. For 8 MB-flash boards the partition table must be shrunk.
- **GPIO35, 36 and 37 are used by the octal PSRAM and flash on N16R8 modules** — don't wire anything to them.
- Power it from a stable 5 V source (router USB port or a phone charger).

### Which USB port?

Most N16R8 dev boards have two USB-C ports:

| Port label | Connects to | Use for |
| --- | --- | --- |
| `UART` / `COM` | CH340 / CP210x → UART0 | Flashing **and** serial log with env `s3` (default) |
| `USB` | The S3's native USB | Flashing; serial log only with env `s3-usb` |

Flashing works through either port. The serial log (boot messages, WiFi status, memory info)
appears on the port that matches the firmware you flashed: standard `firmware.bin` / env `s3` → UART port,
`firmware-usbcdc.bin` / env `s3-usb` → native USB port.

## Installation

### Option A: Web flasher

The page in `docs/` (ESP Web Tools, Chrome/Edge only) flashes bootloader, partition table, firmware and the
blocklist filesystem. It needs the four S3 binaries next to `index.html` — see *Maintainers* below. The
prebuilt C3 binaries were deliberately removed from `docs/` because they would flash the wrong chip image.

### Option B: Prebuilt release with esptool

```
pip install esptool
esptool.py --chip esp32s3 --port /dev/ttyACM0 --baud 921600 write_flash 0x0 full-flash.bin
```

Or the individual files:

```
esptool.py --chip esp32s3 --port /dev/ttyACM0 --baud 921600 \
  --flash_mode qio --flash_freq 80m --flash_size 16MB write_flash \
  0x0      bootloader.bin \
  0x8000   partitions.bin \
  0x10000  firmware.bin \
  0x410000 blocklist-fs.bin
```

If the board does not enter download mode by itself, hold **BOOT**, tap **RESET**, release BOOT, then run esptool.

### Option C: Build from source

```
pip install platformio
git clone <this repo> && cd ESP32-S3-AdBlocker
cp src/secrets.example.h src/secrets.h        # optional; or use the captive portal
mkdir -p data
python3 tools/build_blocklist.py data/blocklist.bin
pio run -e s3 -t upload                       # firmware   (use -e s3-usb for native-USB console)
pio run -e s3 -t uploadfs                     # blocklist filesystem (~12 MB image, takes a minute or two)
pio device monitor
```

`uploadfs` writes the whole ~11.9 MB LittleFS partition, so it is slower than on the C3. If you only want to
change the blocklist later, use the dashboard upload or the remote auto-update instead.

### On-device blocklist sources

The **Blocklists** dashboard page accepts multiple `http://` or `https://` text-list URLs. Sources are downloaded
sequentially, normalized, hashed, externally sorted in LittleFS, deduplicated, Bloom-filtered, validated, and
activated without a PC or Python. Download framing, partitioning, Bloom writes, and final hash validation are
incremental so large feeds do not monopolize the DNS/dashboard loop. The 128 KB default Bloom filter uses the
same header, FNV-1a, Bloom sizing, ordering, and 40-bit hash format as `tools/build_blocklist.py`.

Any failed or empty enabled source aborts the native compile after two retries. The previous `blocklist.bin` is
removed when compilation starts, domain blocking is suspended, and DNS forwarding remains enabled. Temporary
files are cleaned on failure and boot recovery. Manual `.bin` upload and signed remote `.bin` updates remain
available and use the same structural validation before activation.

### First boot

1. On the serial log look for `[mem] heap:…k psram:yes total:8192k` — if it says `psram:NO`, your board is not
   N16R8/OPI or `memory_type` is wrong (see Troubleshooting).
2. The device starts the captive portal **`S3AdBlock-Setup`**; open `http://192.168.4.1`, pick a network from
   the scan list (or type it) and enter its password. At boot the device spends ~10 s trying the saved WiFi
   first — if that fails, the portal comes up immediately (scan results populate a second or two later) with
   the last-used SSID prefilled and a note that the saved password didn't work, like a phone reconnecting
   to a known network.
3. Open `http://s3adblock.local` (or the IP on the serial log) and sign in with **`admin` / `admin`**.
4. **Change the login straight away** (*Dashboard Login* panel, see below). Until you do, the dashboard shows a
   warning banner.
5. Point your router's DNS (or your devices) at the S3's IP, or enable the built-in DHCP server from the dashboard.

### Dashboard login

The default login is **`admin` / `admin`**. It is shared by the web dashboard; network firmware OTA
(ArduinoOTA) uses a separate derived password shown on the dashboard (see below). Change the login from
the dashboard's **Security — Dashboard Credentials** panel:

- Enter the **current password**, a new **username** (1–32 printable ASCII characters, no `:`) and a new
  **password** (8–64 printable ASCII characters), and repeat the password. You can change the username,
  the password, or both at once; each field is validated independently.
- The browser asks you to sign in again afterwards — changing credentials requires authentication with
  the new credentials (HTTP Basic Auth has no server-side sessions to revoke).
- The change request needs the current password again, the CSRF token and a signed-in session. Wrong
  current passwords count toward the same lockout as wrong sign-ins (5 failures in 60 s → HTTP 429).
- Credentials are sent with HTTP Basic Auth over plain HTTP, as before, so anyone able to sniff your LAN can
  read them. Treat this as a home-network login, not as strong protection.
- The serial log no longer prints a password; it only says whether the login is still the default.

**Credential storage.** `/auth.cfg` is versioned. Since v1.4.0 the file stores a **salted SHA-256
verifier** (`salt:verifier`), never the plaintext password:

```
v2
<username>
<32-hex-salt>:<64-hex-verifier>
```

Files written by older firmware (password / token / username lines) are detected and migrated to v2 on
the first boot — existing usernames and passwords keep working. Writes go through a `.tmp` file + rename
so a power loss cannot leave a torn credential file; if saving fails the old credentials stay active.

**Network OTA password.** ArduinoOTA needs the literal password string, which a verifier cannot provide,
so OTA no longer uses the login password. Instead the dashboard shows a derived high-entropy password
(`salt:verifier` hex) under **DHCP Server & System → Network OTA** — copy it into your IDE/`pio` OTA
upload prompt. It is stable across reboots and regenerated whenever the credentials change.

An existing device that was running the older firmware keeps its previous (random) password with username
`admin` until you change it.

### Resetting WiFi and the login (BOOT button)

On the S3, **GPIO0 (BOOT) is a strapping pin**: holding it while the chip leaves reset enters the ROM download
mode, so the C3's "hold BOOT at power-on" cannot work. Instead, **hold BOOT for 5 seconds while the device is
running**. That forgets the saved WiFi, **resets the dashboard login to `admin` / `admin`** (the recovery path if
you forget the password) and reboots into the setup portal.

### Client names

The **Connected Clients** table shows IP/MAC addresses by default. Tap **Rename** on a row to give a device
a friendly name (e.g. `Living Room TV`). Names are stored in `/aliases.cfg` and survive reboots:

- When the device's MAC address is known, the name is bound to the **MAC** and follows the device when its
  IP changes (DHCP).
- When the MAC is unknown, the name is bound to the **IP** — if that IP is later reassigned to a different
  device, the name follows the IP (standard DHCP-aliasing caveat).
- Up to 64 names of 32 characters are kept; names are HTML-escaped when rendered. Tap **Remove name** to
  delete one. Bans are unaffected — they stay bound to the IP as before.
- A text filter above the table searches by name, IP or MAC.

### Static IP

**DHCP Server & System → Static IP (this device)** pins the S3's own address: enable the checkbox, enter
IP / gateway / subnet mask (DNS optional — defaults to the gateway) and save. This is independent of the
DHCP *server* toggle above it, which serves other clients. The setting is stored in `/staticip.cfg`, is
included in backups, and applies on the next WiFi connect or reboot — the device moves to the new address,
so update your bookmarks accordingly. Leave it off for normal DHCP.

Entering the setup portal because the saved WiFi can't be reached (boot failure or a sustained outage)
clears **only** the static IP back to DHCP — a stale static config may be why the join failed. Every other
setting (WiFi credentials, login, bans, aliases, blocklist config) stays intact.

### Backup & restore

**Maintenance → Backup & Restore** downloads a JSON backup (`s3adblock-backup.json`) of the user-configurable
settings: upstream DNS mode, TX power, WiFi power-save, DHCP flag, static IP, blocklist update URL/interval,
require-signed flag, custom blocked domains, banned IPs and client names. Schema version 1,
`device: esp32-s3-n16r8`.

**Secrets are not exported**: the WiFi password and dashboard credentials are deliberately excluded —
re-enter them after a restore (WiFi via the dashboard or the setup portal, login via the credentials panel).
Restore validates the whole file before touching anything: JSON syntax, format marker, schema version,
device model, field types, string/array sizes and numeric ranges are all checked, and the upload is capped
at 96 KB. New config files are written to `.tmp` files first and renamed into place only after every write
succeeds; on any failure the existing configuration is left intact. A successful restore reboots the device.

### Device operations

**Maintenance → Device Operations**:

- **Reboot Device** — authenticated POST, restarts after a short delay.
- **Restore Factory Settings** — requires typing `FACTORY RESET`. Removes the known config files
  (`wifi.cfg`, `auth.cfg`, `upstream.cfg`, `txpower.cfg`, `wifips.cfg`, `dhcp.cfg`, `staticip.cfg`,
  `update.cfg`, `sigreq.cfg`, `custom.txt`, `banned.txt`, `aliases.cfg`) and reboots into the captive-portal setup state
  with `admin`/`admin`. The active blocklist, its signature, both OTA slots and OTA metadata are preserved;
  LittleFS is not formatted. Hold **BOOT** for 5 s while running for the same recovery from serial-free
  situations.

### Firmware update check

**DHCP Server & System → Check for Updates** queries the GitHub "latest release" API for this repository and
compares the tag with the installed firmware version (`1.4.1-s3`). The result shows as *update available*,
*up to date*, or a readable error — the dashboard never claims to be current when the check failed. Checks
are manual only (no periodic polling); the last-check time is shown. Release assets (`firmware.bin`,
`full-flash.bin`, …) are published by `release.yml` on `v*` tags; flashing still goes through the existing
firmware OTA upload or USB — there is no automatic install path.

### New dashboard endpoints (all POST + auth + CSRF unless noted)

| Endpoint | Purpose |
| --- | --- |
| `GET /backupcfg` | Download JSON config backup (auth only) |
| `POST /restorecfg` | Upload + validate + apply backup (multipart file field `f`), reboots on success |
| `POST /alias` | `ip=` + `name=` set name, `ip=` + `del=1` remove; binds MAC when known |
| `POST /reboot` | Reboot after acknowledgement |
| `POST /factoryreset` | `confirm=FACTORY RESET` required; wipes user config, keeps blocklist/OTA |
| `POST /fwcheck` | Manual GitHub-release version check |
| `GET /wifiscan` | WiFi scan for the SSID picker (`?rescan=1` forces a new scan; auth only on the dashboard, open in the captive portal) |
| `POST /setstaticip` | `on=0` → DHCP; `on=1` + `ip`,`gw`,`mask`,`dns`(opt) → static IP for the device itself |
| `GET /dnslog` | Recent DNS queries, newest first (auth only): `t` uptime secs, `ip`, `d` domain, `r` allowed/blocked/failed, `w` reason |
| `POST /dnslogclear` | Clear the in-RAM query log |
| `POST /dnslogpause` | Toggle query-log collection on/off |
| `GET /querystats` | Per-domain query counts split by outcome since boot/last reset (auth only): `d` domain, `a` allowed, `b` blocked, `f` failed |
| `POST /querystatsreset` | Reset query-stat counters |

## Bloom sizing

The Bloom filter is read from the blocklist file into RAM at load. The builder's default is 128 KB (fine up to
~170k domains). With 8 MB PSRAM you can afford much larger filters, which keeps false positives (extra flash
lookups) negligible even for huge lists. Computed with the builder's own formulas (`optimal_k`, FPR =
(1 − e^(−kn/m))^k, per query ≈ 2 suffix checks):

| Domains | `--bloom-bits` | Filter | k | FPR / query | List file | Dashboard OTA? |
| --- | --- | --- | --- | --- | --- | --- |
| 140k | `1048576` (default) | 128 KB | 5 | ~5.4 % | 0.79 MB | yes |
| 540k | `8388608` | 1 MB | 11 | ~0.11 % | 3.57 MB | yes |
| 1.0M | `16777216` | 2 MB | 12 | ~0.06 % | 6.77 MB | no — `uploadfs` (file > 5.9 MB) |
| 1.0M | `8388608` | 1 MB | 6 | ~3.5 % | 5.77 MB | yes (just fits) |

Example (an aggressive ~500k list, with a 1 MB filter):

```
python3 tools/build_blocklist.py data/blocklist.bin --bloom-bits 8388608 \
  https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling-porn-social/hosts \
  https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/ultimate.txt
```

Filters ≤ 192 KB are placed in internal SRAM when at least 96 KB of internal heap would remain free; larger
ones go to PSRAM. The dashboard shows `1024 KB (PSRAM)` or `128 KB` accordingly, and the serial log prints the
placement at load. PSRAM access is slower than SRAM, but a Bloom miss exits at the first zero bit and is still far
cheaper than a flash read.

The 40-bit hash table itself stays in flash. Expected hash collisions (birthday bound, n² / 2·2⁴⁰) stay low:
~0.01 at 140k, ~0.13 at 540k, ~0.45 at 1M domains — i.e. at most one over-blocked domain. The hash table is
*not* copied into PSRAM in this port; that would be a further optimisation.

## Remote updates and signing

The default remote-update URL points at this repository's GitHub Pages feed
(`docs/blocklist.bin`), which `sync-pages.yml` rebuilds on every release and weekly. `src/blocklist_pubkey.h`
holds the ECDSA P-256 public key used to verify signed lists; a feed signed with the matching private key shows
as `signed`, an unsigned one as `UNVERIFIED` (rejected entirely when *require signed* is enabled).
The blocklist format is chip-independent. To publish your own feed, generate your own keypair
(`tools/sign_blocklist.py gen …`), update `src/blocklist_pubkey.h`, and set the update URL in the dashboard.

## Maintainers: releases and the web flasher

- `ci.yml` builds `s3` and `s3-usb`, runs the tests, builds the LittleFS image.
- `release.yml` (on `v*` tags) publishes `firmware.bin`, `firmware-usbcdc.bin`, `bootloader.bin`,
  `partitions.bin`, `blocklist-fs.bin`, `full-flash.bin` (merged: `--chip esp32s3`, qio / 80 MHz / 16 MB,
  filesystem at `0x410000`) and the blocklist.
- The web flasher serves whatever is committed in `docs/`: after a release, copy `bootloader.bin`,
  `partitions.bin`, `firmware.bin`, `blocklist-fs.bin` from the release into `docs/`. The manifest
  already uses chip family `ESP32-S3` and filesystem offset `4259840` (`0x410000`).
- `sync-pages.yml` is unchanged; if you host this in your own repo, adjust the Pages URL in its header comment.

## Troubleshooting

- **`psram:NO` / boot loop with PSRAM errors.** The module is not octal-PSRAM (N16R2/R4 are quad, use
  `board_build.arduino.memory_type = qio_qspi`) or the build used the wrong memory type for your module.
  Check your module's datasheet against the memory-type options in the arduino-esp32 / PlatformIO docs.
- **No serial output.** Wrong port for the firmware variant (see *Which USB port?*), or flash with the other env.
- **Can't enter download mode.** Hold BOOT, tap RESET, release BOOT.
- **ModemManager (Linux)** may grab the port: `sudo systemctl stop ModemManager`.
- **`[bl] bloom malloc failed`** — no PSRAM and not enough internal heap; lookups still work, just via flash.
- **Dashboard blocklist upload says the filesystem is full** — the file is larger than half the ~11.9 MB
  LittleFS (staging copy). Use `uploadfs`.

## Credits and license

Inspired by [s60sc/ESP32_AdBlocker](https://github.com/s60sc/ESP32_AdBlocker). Port of the ESP32-C3 AdBlocker
project. MIT — see [LICENSE](LICENSE).
