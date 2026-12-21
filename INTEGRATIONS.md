# Automatic integrations: OpenClaw + Codex + Claude Code

One command detects which agents are installed, checks versions, and links
ClawTriage into the project — dry-run first, nothing sent, no secrets.

```bash
python3 integrations/clawtriage_integrate.py detect
python3 integrations/clawtriage_integrate.py install --target .          # dry-run
python3 integrations/clawtriage_integrate.py install --target . --apply  # write
```

## What gets linked (project-local, idempotent, backups kept)

| Agent | Skill | Instructions | Hooks |
|---|---|---|---|
| OpenClaw | `skills/wp-security-triage/SKILL.md` | `AGENTS.md` marker block | — (skill-driven) |
| Codex | `.agents/skills/wp-security-triage/SKILL.md` | `AGENTS.md` marker block | `.codex/hooks.json` + `.codex/config.toml` `[features] hooks = true` |
| Claude Code | `.claude/skills/wp-security-triage/SKILL.md` | `CLAUDE.md` marker block | `.claude/settings.json` hooks (merged, existing settings preserved) |

The shared hook (`integrations/hook_guard.py`) prints a SessionStart status
and blocks obvious external send/submit commands in PreToolUse unless the
human sets `CLAWTRIAGE_APPROVED=1` for that command. Re-running the installer
changes nothing (marker-checked); invalid user JSON is never touched.

## Version compatibility

- **OpenClaw** versions are `YYYY.M.PATCH`: patch ≥ 33 is the
  **extended-stable** (LTS-like) line, patch < 33 is **stable/main**.
  Supported: **2026.10.33 extended-stable through the 2026.12 series** on
  stable/main (beta/dev of the same series link the same portable skill).
  Older than 2026.10.33 is refused with a clear message; newer than 2026.12
  links the portable skill and flags "newer than tested".
- **Codex**: ≥ 0.129 full (skills + AGENTS.md + hooks, canonical
  `[features].hooks`); 0.100–0.128 skills + AGENTS.md; older AGENTS.md only.
  Non-managed Codex hooks may need one-time trust (`/hooks`) in the client.
- **Claude Code**: ≥ 1.0 full (skill + CLAUDE.md + settings hooks);
  older CLAUDE.md only. Version-unreadable binaries get portable files only.

Honest limits: detection is PATH + `--version` based; hook trust prompts and
client UI steps stay with the human; compatibility tiers for Codex/Claude are
based on documented file locations, not a lab test of every release.
