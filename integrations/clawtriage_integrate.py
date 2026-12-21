#!/usr/bin/env python3
"""Detect OpenClaw/Codex/Claude Code and link ClawTriage automatically.

Safe by design: dry-run by default, idempotent marker blocks, JSON merge
preserves existing settings, backups before edits, no secrets read/written,
nothing is sent or submitted. `--apply` writes project-local files only.
"""
import argparse, json, os, re, shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARK = "clawtriage:auto-integration:v1"
SKILL_SRC = ROOT / "skills/wp-security-triage/SKILL.md"

# Compatibility policy (see INTEGRATIONS.md for sources/limits).
# OpenClaw uses YYYY.M.PATCH: patch>=33 is extended-stable (LTS-like),
# patch<33 is stable/main line. Ahmed asked: from 2026.10.33 extended-stable
# through the 2026.12 series on the main/stable channel.
OPENCLAW_MIN = (2026, 10, 33)
OPENCLAW_MAX_SERIES = (2026, 12)  # inclusive year.month
CODEX_HOOKS_MIN = (0, 129, 0)    # canonical [features].hooks (renamed from codex_hooks)
CODEX_SKILL_MIN = (0, 100, 0)    # broad AGENTS.md/skills tier; older = instructions only
CLAUDE_MIN = (1, 0, 0)           # skills/hooks/settings tier; older = CLAUDE.md only

def parse_version(text):
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    return tuple(int(x or 0) for x in m.groups()) if m else None

def probe(binary):
    path = shutil.which(binary)
    if not path:
        return {"binary": binary, "found": False, "version": None, "raw": ""}
    raw = ""
    for args in (["--version"], ["version"], ["-v"]):
        try:
            r = subprocess.run([path, *args], capture_output=True, text=True, timeout=5)
            raw = (r.stdout + r.stderr).strip().splitlines()[0] if (r.stdout + r.stderr).strip() else ""
            if parse_version(raw):
                break
        except Exception:
            pass
    v = parse_version(raw)
    return {"binary": binary, "found": True, "path": path,
            "version": ".".join(map(str, v)) if v else None, "raw": raw[:120]}

def openclaw_channel(v):
    if not v: return "unknown"
    if v[2] >= 33: return "extended-stable"
    return "stable/main"

def compat(tool, v):
    if v is None:
        return {"tier": "unknown-version", "ok": True,
                "note": "binary found but version unreadable; installing portable files only"}
    if tool == "openclaw":
        if v < OPENCLAW_MIN:
            return {"tier": "too-old", "ok": False, "channel": openclaw_channel(v),
                    "note": "need >=2026.10.33 (extended-stable) or a 2026.11/2026.12 stable build"}
        if (v[0], v[1]) > OPENCLAW_MAX_SERIES:
            return {"tier": "newer-than-tested", "ok": True, "channel": openclaw_channel(v),
                    "note": "newer than 2026.12 series; portable skill installed, re-verify hooks"}
        return {"tier": "full", "ok": True, "channel": openclaw_channel(v),
                "note": "2026.10.33 extended-stable through 2026.12 stable/main"}
    if tool == "codex":
        if v >= CODEX_HOOKS_MIN:
            return {"tier": "full", "ok": True, "note": "skills + AGENTS.md + hooks ([features].hooks)"}
        if v >= CODEX_SKILL_MIN:
            return {"tier": "skills-only", "ok": True, "note": "skills + AGENTS.md; hooks need >=0.129"}
        return {"tier": "instructions-only", "ok": True, "note": "AGENTS.md only on this version"}
    if tool == "claude":
        if v >= CLAUDE_MIN:
            return {"tier": "full", "ok": True, "note": "skill + CLAUDE.md + settings hooks"}
        return {"tier": "instructions-only", "ok": True, "note": "CLAUDE.md only on this version"}
    return {"tier": "unknown", "ok": False, "note": ""}

def detect():
    out = {}
    for tool, binary in (("openclaw", "openclaw"), ("codex", "codex"), ("claude", "claude")):
        p = probe(binary)
        v = parse_version(p.get("raw", ""))
        p["compat"] = compat(tool, v) if p["found"] else {"tier": "not-installed", "ok": False, "note": "not on PATH"}
        out[tool] = p
    return out

INSTRUCTIONS = f"""<!-- {MARK} -->
## ClawTriage (auto-linked)
Before submitting/sending any vulnerability report or client reply, run the
ClawTriage gates: `python3 skills/wp-security-triage/scripts/triage.py` (or the
linked skill). Never submit duplicates, out-of-scope, or unproven findings.
Human approval is required before any external send. No secrets in reports.
<!-- /{MARK} -->
"""

def upsert_marked(path, block, actions, apply):
    old = path.read_text() if path.exists() else ""
    if MARK in old:
        actions.append(f"keep {path} (already linked)")
        return
    actions.append(f"{'write' if apply else 'would write'} {path}")
    if apply:
        path.parent.mkdir(parents=True, exist_ok=True)
        if old:
            shutil.copy2(path, path.with_suffix(path.suffix + ".clawtriage.bak"))
        path.write_text(old.rstrip() + "\n\n" + block if old else block)

def copy_skill(dest, actions, apply):
    actions.append(f"{'copy' if apply else 'would copy'} skill -> {dest}")
    if apply:
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SKILL_SRC, dest)

def merge_json_hooks(path, hook_cmd, actions, apply):
    data = {}
    if path.exists():
        try:
            data = json.loads(path.read_text() or "{}")
        except json.JSONDecodeError:
            actions.append(f"skip {path} (invalid JSON; not touching user settings)")
            return
    hooks = data.setdefault("hooks", {})
    changed = False
    for event, matcher in (("SessionStart", ""), ("PreToolUse", "Bash")):
        entries = hooks.setdefault(event, [])
        flat = json.dumps(entries)
        if MARK not in flat:
            entries.append({"matcher": matcher, "hooks": [
                {"type": "command", "command": hook_cmd, "_clawtriage": MARK}]})
            changed = True
    if not changed:
        actions.append(f"keep {path} (hooks already linked)")
        return
    actions.append(f"{'merge' if apply else 'would merge'} hooks -> {path}")
    if apply:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            shutil.copy2(path, path.with_suffix(".json.clawtriage.bak"))
        path.write_text(json.dumps(data, indent=2) + "\n")

def ensure_codex_config(path, actions, apply):
    old = path.read_text() if path.exists() else ""
    if MARK in old:
        actions.append(f"keep {path} (already linked)"); return
    block = f"\n# {MARK}\n[features]\nhooks = true\n"
    # If [features] already exists, appending a second table breaks TOML:
    # only add the marker comment + rely on hooks.json in that case.
    if "[features]" in old:
        block = f"\n# {MARK} (existing [features] kept; ensure hooks = true)\n"
    actions.append(f"{'write' if apply else 'would write'} {path}")
    if apply:
        path.parent.mkdir(parents=True, exist_ok=True)
        if old:
            shutil.copy2(path, path.with_suffix(".toml.clawtriage.bak"))
        path.write_text(old.rstrip() + "\n" + block if old else block.lstrip())

def install(target, apply, detected=None):
    target = Path(target).resolve()
    detected = detected or detect()
    actions, linked = [], []
    guard = f"python3 {ROOT}/integrations/hook_guard.py"
    # OpenClaw: skill in workspace skills/ (portable across channels)
    if detected["openclaw"]["found"] and detected["openclaw"]["compat"]["ok"]:
        copy_skill(target / "skills/wp-security-triage/SKILL.md", actions, apply)
        upsert_marked(target / "AGENTS.md", INSTRUCTIONS, actions, apply)
        linked.append("openclaw")
    # Codex: .agents/skills + AGENTS.md + .codex hooks/config by tier
    if detected["codex"]["found"]:
        tier = detected["codex"]["compat"]["tier"]
        if tier in ("full", "skills-only", "unknown-version"):
            copy_skill(target / ".agents/skills/wp-security-triage/SKILL.md", actions, apply)
        upsert_marked(target / "AGENTS.md", INSTRUCTIONS, actions, apply)
        if tier == "full":
            merge_json_hooks(target / ".codex/hooks.json", guard, actions, apply)
            ensure_codex_config(target / ".codex/config.toml", actions, apply)
        linked.append("codex")
    # Claude Code: .claude/skills + CLAUDE.md + .claude/settings.json hooks
    if detected["claude"]["found"]:
        tier = detected["claude"]["compat"]["tier"]
        if tier in ("full", "unknown-version"):
            copy_skill(target / ".claude/skills/wp-security-triage/SKILL.md", actions, apply)
            merge_json_hooks(target / ".claude/settings.json", guard, actions, apply)
        upsert_marked(target / "CLAUDE.md", INSTRUCTIONS, actions, apply)
        linked.append("claude")
    if not linked:
        actions.append("no supported agent detected on PATH; nothing linked "
                       "(install OpenClaw/Codex/Claude Code, then re-run)")
    return {"target": str(target), "applied": apply, "detected": detected,
            "linked": linked, "actions": actions}

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=["detect", "install"])
    ap.add_argument("--target", default=".")
    ap.add_argument("--apply", action="store_true", help="write files (default: dry-run)")
    a = ap.parse_args()
    result = detect() if a.command == "detect" else install(a.target, a.apply)
    print(json.dumps(result, indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
