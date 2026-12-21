#!/usr/bin/env python3
"""Shared SessionStart/PreToolUse guard for Codex + Claude Code hooks.

Reads hook JSON on stdin. SessionStart: prints a one-line status.
PreToolUse: blocks (exit 2) obvious external-send/submit commands unless
CLAWTRIAGE_APPROVED=1 is set by the human for that command. Never reads
secrets, never sends anything itself.
"""
import json, os, re, sys

SEND_PATTERNS = [
    r"patchstack\.com/database/report",
    r"\b(sendmail|msmtp)\b",
    r"gmail.*\b(send|reply)\b",
    r"clawtriage.*\b(submit|send)\b",
]

def main():
    try:
        data = json.load(sys.stdin)
    except Exception:
        data = {}
    event = data.get("hook_event_name") or data.get("event") or ""
    if event == "SessionStart" or not data:
        print("ClawTriage linked: gate every report/reply before sending; "
              "human approval required for external sends.")
        return 0
    cmd = ""
    tool_input = data.get("tool_input") or {}
    if isinstance(tool_input, dict):
        cmd = str(tool_input.get("command") or "")
    cmd = cmd or str(data.get("command") or "")
    if cmd and os.environ.get("CLAWTRIAGE_APPROVED") != "1":
        for pat in SEND_PATTERNS:
            if re.search(pat, cmd, re.I):
                print("ClawTriage guard: external send/submit blocked. Run the "
                      "gates, get human approval, then re-run with "
                      "CLAWTRIAGE_APPROVED=1.", file=sys.stderr)
                return 2
    return 0

if __name__ == "__main__":
    sys.exit(main())
