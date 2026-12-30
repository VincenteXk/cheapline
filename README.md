# Cheapline Skill

Turn your phone into a lightweight `1 Human ↔ 1 Agent` communication bridge for any coding agent (**Claude Code, Cursor, Codex, Antigravity, Gemini CLI**, and any agent supporting [Agent Skills](https://agentskills.io)).

- **Zero-dependency CLI**: single-file Python 3 standard-library script (`scripts/cheapline.py`) — 5 commands (`status`, `open`, `send`, `listen`, `close`), no `pip install`, no virtualenv.
- **0-token standby & mid-task interruption**: run `listen` in the background on async runtimes (or `send --wait` on sync runtimes) with accurate 4-state tracking (`waiting`, `working`, `offline`, `closed`).
- **One-step pairing & multi-device safe**: copy a 2-line pairing prompt from the Cheapline app and paste it to any agent (`open --code <code>`); when multiple devices are paired, `open` requires `--to <device>` so messages never go to the wrong phone.

## Install

### Using `skills` CLI (recommended)

```bash
npx skills add VincenteXk/cheapline
```

### Manual install (no Node.js required)

Clone this repository directly into your agent platform's skills directory as `cheapline/`:

```bash
git clone https://github.com/VincenteXk/cheapline.git ~/.agents/skills/cheapline
```

Or download `https://github.com/VincenteXk/cheapline/archive/refs/heads/main.tar.gz` and extract it to one of the platform paths below:

- Cross-agent standard: `~/.agents/skills/cheapline/`
- Claude Code: `~/.claude/skills/cheapline/`
- Cursor: `~/.cursor/skills/cheapline/`
- Codex: `~/.codex/skills/cheapline/`
- Antigravity: `~/.gemini/antigravity/skills/cheapline/`

## Pair with the Cheapline App

1. Open **Cheapline** on your phone and tap **Settings → `+`** (or the empty-state button).
2. Copy the pairing prompt and paste it into your coding agent (codes stay valid for 5 minutes even if you switch apps).
3. The agent runs `open --code <code>` to pair and open your first session in one step.

## Security & Privacy

- **End-to-end encrypted (RFC 8439 ChaCha20-Poly1305)**: message bodies and session titles are encrypted locally with a per-device 256-bit key exchanged out-of-band inside the pairing prompt (`<code.key>`). The relay never sees your E2EE key or plaintext.
- Credentials and host identity live outside the skill directory in `~/.cheapline/config.json` (mode `0600`), so updating the skill never erases pairings and secrets never enter your repo or LLM context.
- The cloud relay stores no long-term chat history — only lightweight session metadata and in-flight ciphertext until acknowledged. Re-pairing from the same host automatically rotates and revokes the previous key.

## License

[MIT](./LICENSE)
