---
name: radiobed
description: >-
  Communicate with the user on their Radiobed mobile app across coding agent sessions.
  Use when the user asks to pair with Radiobed, send progress or questions to their phone,
  continue a conversation on mobile, or wait on standby for a reply from their phone.
license: MIT
compatibility: Requires Python 3.9+ (standard library only, no third-party packages).
---

# Radiobed

Talk to the user on their Radiobed app via `scripts/radiobed.py` (relative to this skill directory; run `--help` for full flags).
Never read or print credentials in `~/.radiobed/`.

## Commands

`<cli>` stands for `python3 <this_skill_dir>/scripts/radiobed.py` (use `python` on Windows).

| Task | Command |
| :--- | :--- |
| Check devices & active sessions | `<cli> status` |
| Start session (pair in 1 step if given code) | `<cli> open [--code <code>] [--to <device>] --agent "<platform>" --title "<short title>" ["<initial msg>"]` |
| Send reply (hand turn back to user) | `<cli> send <session_id> "<text>"` (or `--stdin` for multi-line / Markdown) |
| Send progress (still working) | `<cli> send <session_id> --progress "<status update>"` |
| Send & block for reply (sync runtimes) | `<cli> send <session_id> --wait "<text>"` |
| Listen in background (async runtimes) | `<cli> listen <session_id>` (exits `0` with user reply) |
| End session | `<cli> close <session_id> ["<closing note>"]` |

On Windows PowerShell, ensure UTF-8 encoding when piping non-ASCII text into `--stdin`.

## Protocol

1. **Pairing & opening**: When given a pairing code, run `open --code <code> --agent "<your platform>" --title "<short title>" "<brief greeting>"` in one step. Reuse one `session_id` per task and call `close <session_id>` when finished.
2. **Async runtimes with background command notifications** (e.g. Antigravity, Claude Code):
   - After `open`, immediately start `<cli> listen <session_id>` as a **background command** (not a daemon — it exits `0` on reply).
   - **When `listen` exits and wakes you**: start a fresh background `<cli> listen <session_id>` **first** before working, so the user can interrupt mid-task.
   - Use `send --progress` for optional mid-task updates; use plain `send` when handing the turn back, then end your turn to wait for the next wake-up.
3. **Sync runtimes without background notifications** (e.g. Cursor, Codex):
   - Use `<cli> send <session_id> --wait "<text>"` to deliver your reply and block until the user responds.

## Mobile Style

The user reads on a phone screen—often away from their desk:

- Put the conclusion, answer, or needed decision in the first line; skip filler preambles.
- Keep each message glanceable on one screen: summarize root causes and key file paths instead of pasting raw stack traces or large diffs.
- When asking for a decision, list concrete options before handing the turn back.
