# Project preferences

## Agent handoff — AGENTS_COLLAB.md

`AGENTS_COLLAB.md` is the shared handoff document. **Every agent must keep it current** so the next agent (or the same one weeks later) can pick up exactly where work stopped.

- **Read it at the start of every session** before touching code — it documents the architecture, all implemented changes, and known gotchas.
- **Update it before finishing any task that changed code, config, or behavior** — do not leave the doc stale.
- Append a dated entry to the change log (section 4) with: what changed, why, which files/functions, and how it was verified. If architecture, endpoints, persisted files, or conventions changed, update the relevant earlier sections too — the doc must describe the *current* state, not accumulate contradictions.
- Keep entries factual and compact; no filler. If a change was reverted, note the revert.
- Commit `AGENTS_COLLAB.md` together with the code changes it describes (one commit, not a separate docs commit later).
- If two agents' edits to `AGENTS_COLLAB.md` conflict on merge/pull, resolve by keeping both entries — never drop another agent's change-log entry.

## Git

- **NEVER push to GitHub** (or any remote). Commits stay local unless the user explicitly asks to push.
- **NEVER add the `Co-Authored-By: Devin` trailer** to commit messages. Write plain commit messages with no co-author line.
