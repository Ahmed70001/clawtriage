#!/usr/bin/env python3
"""Integration tests: version logic, dry-run, idempotent apply, JSON merge
preservation, hook guard. Temp dirs only, no network, no secrets."""
import json, os, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent / "integrations"))
import clawtriage_integrate as ci

passed = failed = 0
def check(name, cond):
    global passed, failed
    print(("PASS" if cond else "FAIL"), name)
    passed, failed = passed + bool(cond), failed + (not cond)

# OpenClaw versioning: 2026.10.33 extended-stable .. 2026.12 stable/main
check("openclaw 2026.10.33 full extended", ci.compat("openclaw", (2026,10,33))["tier"] == "full"
      and ci.openclaw_channel((2026,10,33)) == "extended-stable")
check("openclaw 2026.12.5 full stable", ci.compat("openclaw", (2026,12,5))["tier"] == "full"
      and ci.openclaw_channel((2026,12,5)) == "stable/main")
check("openclaw 2026.10.32 too old", ci.compat("openclaw", (2026,10,32))["ok"] is False)
check("openclaw 2027.1 newer flagged", ci.compat("openclaw", (2027,1,1))["tier"] == "newer-than-tested")
check("codex 0.129 hooks full", ci.compat("codex", (0,129,0))["tier"] == "full")
check("codex 0.110 skills-only", ci.compat("codex", (0,110,0))["tier"] == "skills-only")
check("claude 2.x full", ci.compat("claude", (2,0,0))["tier"] == "full")
check("version parse", ci.parse_version("codex-cli 0.154.0") == (0,154,0))

fake = {t: {"binary": t, "found": True, "version": "x", "raw": "",
            "compat": ci.compat(t, v)}
        for t, v in (("openclaw",(2026,12,5)), ("codex",(0,154,0)), ("claude",(2,0,0)))}

with tempfile.TemporaryDirectory() as td:
    target = Path(td)
    (target / ".claude").mkdir()
    (target / ".claude/settings.json").write_text(json.dumps({"model": "keep-me"}))
    dry = ci.install(target, apply=False, detected=fake)
    check("dry-run writes nothing", not (target / "AGENTS.md").exists() and dry["linked"] == ["openclaw","codex","claude"])
    r1 = ci.install(target, apply=True, detected=fake)
    for rel in ("skills/wp-security-triage/SKILL.md", ".agents/skills/wp-security-triage/SKILL.md",
                ".claude/skills/wp-security-triage/SKILL.md", "AGENTS.md", "CLAUDE.md",
                ".codex/hooks.json", ".codex/config.toml", ".claude/settings.json"):
        check(f"linked {rel}", (target / rel).exists())
    settings = json.loads((target / ".claude/settings.json").read_text())
    check("existing settings preserved", settings.get("model") == "keep-me" and "hooks" in settings)
    before = {str(p): p.read_text() for p in target.rglob("*") if p.is_file()}
    ci.install(target, apply=True, detected=fake)
    after = {str(p): p.read_text() for p in target.rglob("*") if p.is_file()
             and "clawtriage.bak" not in p.name}
    check("idempotent re-run", all(before[k] == v for k, v in after.items()))
    check("no secret-looking content", "api_key" not in json.dumps(after).lower())

guard = Path(__file__).parent / "integrations/hook_guard.py"
def run_guard(payload, env=None):
    e = dict(os.environ); e.update(env or {})
    return subprocess.run([sys.executable, str(guard)], input=json.dumps(payload),
                          capture_output=True, text=True, env=e)
check("guard sessionstart ok", run_guard({"hook_event_name": "SessionStart"}).returncode == 0)
check("guard blocks submit", run_guard({"hook_event_name": "PreToolUse",
      "tool_input": {"command": "curl https://patchstack.com/database/report"}}).returncode == 2)
check("guard allows approved", run_guard({"hook_event_name": "PreToolUse",
      "tool_input": {"command": "curl https://patchstack.com/database/report"}},
      {"CLAWTRIAGE_APPROVED": "1"}).returncode == 0)
check("guard allows normal cmd", run_guard({"hook_event_name": "PreToolUse",
      "tool_input": {"command": "ls -la"}}).returncode == 0)

print(f"eval_integrations: {passed}/{passed+failed} passed")
sys.exit(1 if failed else 0)
