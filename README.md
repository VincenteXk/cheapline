# Radiobed Skill

Turn your phone into a lightweight, multi-session chat terminal for any coding agent (**Claude Code, Cursor, Codex, Antigravity, Gemini CLI**, and any agent that supports [Agent Skills](https://agentskills.io)).

- **Zero-dependency CLI**: single-file Python 3 standard-library script (`scripts/radiobed.py`) — no `pip install`, no virtualenv.
- **Overnight 0-token standby**: run `listen` as a background command in your coding agent; wake the agent the instant you reply from your phone.
- **Multi-agent conversations**: Cursor, Claude Code, and multiple concurrent sessions appear as separate conversations on your phone with live waiting/idle indicators.
- **One-paste pairing**: open the Radiobed mobile app, tap copy on the Pairing screen, and paste the prompt to any agent.

## Install the Skill

### Using `skills` CLI (recommended)

```bash
npx skills add VincenteXk/radiobed
```

### Manual install (no Node.js required)

Download the tarball (`https://github.com/VincenteXk/radiobed/archive/refs/heads/main.tar.gz`) and copy `skills/radiobed/` into your agent platform's skills directory:

- Cross-agent standard: `~/.agents/skills/radiobed/`
- Claude Code: `~/.claude/skills/radiobed/`
- Cursor: `~/.cursor/skills/radiobed/`
- Codex: `~/.codex/skills/radiobed/`
- Antigravity: `~/.gemini/antigravity/skills/radiobed/`

## Pairing with the Radiobed Mobile App

1. Open the **Radiobed** app on your phone and open **Settings → `+`** next to Authorized Devices (or tap **Pair device** on the empty home screen).
2. Copy the pairing prompt and paste it to your coding agent (the one-time code stays valid for 5 minutes even after you switch apps).
3. The agent installs the skill (if needed), exchanges the one-time code against the default relay (`https://radiobed.thoughtdom.com`, overridable via `--server` or `RADIOBED_SERVER`), stores the client key locally in `~/.radiobed/config.json`, and sends a greeting to confirm connectivity.

Credentials are stored outside the skill directory (`~/.radiobed/config.json`, mode `0600`) so updating the skill never erases your pairing and secrets never enter your git repository or LLM chat history.

## License

[MIT](./LICENSE)
