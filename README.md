# Radiobed Skill

Turn your phone into a lightweight `1 Human ↔ 1 Agent` communication bridge for any coding agent (**Claude Code, Cursor, Codex, Antigravity, Gemini CLI**, and any agent supporting [Agent Skills](https://agentskills.io)).

- **Zero-dependency CLI**: single-file Python 3 standard-library script (`scripts/radiobed.py`) — 5 commands (`status`, `open`, `send`, `listen`, `close`), no `pip install`, no virtualenv.
- **0-token standby & mid-task interruption**: run `listen` in the background on async runtimes (or `send --wait` on sync runtimes) with accurate 4-state tracking (`waiting`, `working`, `offline`, `closed`).
- **One-step pairing & multi-device safe**: copy a 2-line pairing prompt from the Radiobed app and paste it to any agent (`open --code <code>`); pairing a friend's phone never overwrites your default device.

## Install

### Using `skills` CLI (recommended)

```bash
npx skills add VincenteXk/radiobed
```

### Manual install (no Node.js required)

Clone this repository directly into your agent platform's skills directory as `radiobed/`:

```bash
git clone https://github.com/VincenteXk/radiobed.git ~/.agents/skills/radiobed
```

Or download `https://github.com/VincenteXk/radiobed/archive/refs/heads/main.tar.gz` and extract it to one of the platform paths below:

- Cross-agent standard: `~/.agents/skills/radiobed/`
- Claude Code: `~/.claude/skills/radiobed/`
- Cursor: `~/.cursor/skills/radiobed/`
- Codex: `~/.codex/skills/radiobed/`
- Antigravity: `~/.gemini/antigravity/skills/radiobed/`

## Pair with the Radiobed App

1. Open **Radiobed** on your phone and tap **Settings → `+`** (or the empty-state button).
2. Copy the pairing prompt and paste it into your coding agent (codes stay valid for 5 minutes even if you switch apps).
3. The agent runs `open --code <code>` to pair and open your first session in one step.

## Security & Privacy

- Credentials and host identity live outside the skill directory in `~/.radiobed/config.json` (mode `0600`), so updating the skill never erases pairings and secrets never enter your repo or LLM context.
- The cloud relay stores no long-term chat history — only lightweight session metadata and in-flight messages until acknowledged. Re-pairing from the same host automatically rotates and revokes the previous key.

## License

[MIT](./LICENSE)
