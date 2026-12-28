---
name: radiobed
description: >-
  Communicate with the user on their Radiobed mobile app across coding agent sessions.
  Use when the user asks to pair with Radiobed, send progress or questions to their phone,
  continue a conversation on mobile, or wait on standby for a reply from their phone.
compatibility: Requires Python 3.9+ (standard library only, no third-party packages).
---

# Radiobed

Talk to the user on their Radiobed mobile app via `scripts/radiobed.py` (relative to this skill directory).
Credentials live outside this skill in `~/.radiobed/config.json` and are managed solely by the CLI — **never read or print `~/.radiobed/config.json`**.

Use `python3` on macOS/Linux and `python` on Windows. Below `<cli>` stands for `<this_skill_dir>/scripts/radiobed.py`.

## Commands

- **Check pairing status**
  ```bash
  python3 <cli> status
  ```
- **Pair with phone** (one-time code valid for 5 min)
  ```bash
  python3 <cli> pair --server <url> --code <code>
  ```
- **Open a new conversation session** (one `session_id` per independent task/agent thread; keep it in your context)
  ```bash
  python3 <cli> open --agent "<your platform name>" --title "<short task title>"
  ```
  Pass `--message "<greeting>"` to open and send the first message in one call.
- **Send a message (one-way, returns immediately)**
  ```bash
  python3 <cli> send <session_id> "<message>"
  ```
  For multi-line or Markdown messages containing quotes, pipe via stdin:
  ```bash
  python3 <cli> send <session_id> --stdin <<'EOF'
  ...
  EOF
  ```
- **Wait for the user's reply (long-polling with auto-reconnect)**
  ```bash
  python3 <cli> listen <session_id>
  ```
  Blocks until the user replies on that session, prints their reply to stdout, acknowledges delivery, and exits `0`. Pass `--timeout <seconds>` only when a finite wait is required (`0` = wait indefinitely).
- **Send and wait in one step**
  ```bash
  python3 <cli> ask <session_id> "<question>"
  ```
- **End a conversation permanently** (locks the mobile input so the user will not reply to a finished agent)
  ```bash
  python3 <cli> close <session_id> ["<optional closing note>"]
  ```

## Operating Rules

1. **Overnight / idle standby (0 tokens)**: When the user expects a delayed reply or puts you on standby, run `listen <session_id>` (or `ask`) as a **background command** if your runtime notifies you on command completion, then end your turn and wait for the completion callback. Never poll in a sleep loop.
2. **One session per task**: Reuse the same `session_id` throughout the same conversation so mobile chat history stays grouped cleanly. Include `--agent` (e.g. `Claude Code`, `Cursor`, `Codex`, `Antigravity`) and a concise `--title` on `open`.
3. **Close when done**: When a task is completely finished and you will not listen on this session again, run `close <session_id>` so the phone clearly marks the conversation as ended.
4. **Mobile-friendly messages**: Lead with the conclusion or question; keep messages concise and scannable with clean Markdown (lists/code spans rather than giant dumps).
5. **First-time pairing prompt**: When the user pastes a Radiobed pairing prompt, run `pair`, then `open --agent "<your platform>" --title "Connected" --message "<brief greeting>"` so the user sees confirmation on their phone immediately.
6. **Revoked key**: If any command exits with an unauthorized/revoked error, tell the user to open the Radiobed pairing sheet and paste a fresh pairing prompt.
