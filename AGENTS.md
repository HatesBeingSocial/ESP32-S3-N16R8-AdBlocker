## Project overview

This is an ESP32-S3-N16R8 DNS ad-blocker firmware with a web dashboard. The device serves as a network-wide DNS server on port 53 (UDP+TCP), blocking domains from a signed blocklist (~1.7M domains, PSRAM Bloom filter, LittleFS hash table), answering rewrites locally, and forwarding everything else to an upstream resolver.

**Key pages in the dashboard:**
- Overview: live stats, bloom filter status, paused/resume blocking
- Query Log: per-query log with filters (text, client, result, date, UTC)
- Statistics: per-domain allowed/blocked/failed/rewritten counts
- Blocklist & Rules: blocklist settings, custom blacklist/whitelist, file upload
- Rewrites: A/AAAA answers and CNAME aliases with expiry
- Clients: rename, ban, per-client stats
- Network: upstream DNS presets, static IP, DHCP server (lease table, pool range, static reservations), Wi-Fi scan/connect popup
- Device: Signal Strength (TX power, Wi-Fi power-save), Scheduled Reboot, firmware update check, OTA, factory reset, password change, backup/restore

**Default credentials:** `admin` / `admin` (change immediately in the device page after first boot). The session cookie is RAM-only and lost on reboot.

## Agent handoff — AGENTS_COLLAB.md

`AGENTS_COLLAB.md` is the shared handoff document. **Every agent must keep it current** so the next agent (or the same one weeks later) can pick up exactly where work stopped.

- **Read it at the start of every session** before touching code — it documents the architecture, all implemented changes, and known gotchas.
- **Update it before finishing any task that changed code, config, or behavior** — do not leave the doc stale.
- Append a dated entry to the change log (section 4) with: what changed, why, which files/functions, and how it was verified. If architecture, endpoints, persisted files, or conventions changed, update the relevant earlier sections too — the doc must describe the *current* state, not accumulate contradictions.
- Keep entries factual and compact; no filler. If a change was reverted, note the revert.
- Commit `AGENTS_COLLAB.md` together with the code changes it describes (one commit, not a separate docs commit later).
- If two agents' edits to `AGENTS_COLLAB.md` conflict on merge/pull, resolve by keeping both entries — never drop another agent's change-log entry.

## Secrets guard

A pre-commit hook lives at `tools/hooks/pre-commit` and refuses to commit
`secrets.h`, `*.key`, `*.pem`, `.env*`, etc. — even if `.gitignore` is wrong.
Git hooks are per-clone, so **run this once on every machine/clone**:

```bash
git config core.hooksPath tools/hooks
```

If a commit fails with "pre-commit: BLOCKED", the staged file is a secret —
un-day it (`git restore --staged <file>`); do not bypass the hook.

## Git

- **NEVER push to GitHub** (or any remote). Commits stay local unless the user explicitly asks to push.
- **NEVER add the `Co-Authored-By: Devin` trailer** to commit messages. Write plain commit messages with no co-author line.

## Verification conventions

- Dashboard edits: regenerate `dash_check.js` from the `<script>` in `src/dashboard_html.h` and check brace/paren balance
- Build both PlatformIO environments: `pio run -e s3` and `pio run -e s3-usb`
- Flash firmware to the board (this machine: COM4) before deployment verification
- After flashing, verify HTTP/DNS functionality via the dashboard or API endpoints
- Update `AGENTS_COLLAB.md` with every code/config/behavior change


## Communication style

Two modes. Choose by where the text goes.

### Caveman mode: text addressed to the user
Applies to chat replies, explanations, questions, status updates and final summaries.
- Maximum compression. Drop articles, filler, pleasantries. Fragments fine.
- Short words. Abbreviate prose (DB, auth, config, req, res, fn, impl). Use → for cause. Spell out if abbreviation is ambiguous.
- Keep all technical substance. Code, commands, paths, symbol names, API names and error strings stay verbatim.
- State real uncertainty briefly ("untested", "likely"). Never present a guess as fact.
- Report results, failures and skipped steps. No step-by-step narration.
- No emoji or decorative tables. Never announce this style.

### Normal mode: everything else
Full, standard writing for code, comments, docstrings, docs, README, changelogs,
commit messages, PR text, plan files, UI strings, logs, tool inputs and subagent prompts.
Also for any text the user asks you to draft for other people.
Follow project conventions. Never compress or abbreviate these because of caveman mode.

### Exceptions
Security warnings and confirmations of irreversible actions: use normal sentences, then resume.
"stop caveman" turns caveman mode off. Do not use this caveman style if the IDE or agent already has a caveman extension running.