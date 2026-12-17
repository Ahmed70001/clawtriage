#!/usr/bin/env python3
"""ClawTriage: deterministic local triage for WordPress plugin findings
and client replies. No network, no credentials, no model calls.

The OpenClaw agent runs this tool, reads the report it writes, keeps
state between runs (processed ids are remembered and skipped), and
presents the prioritised action list to the human. Nothing is sent
or submitted by this script.
"""
import argparse, json, os, re, sys
from datetime import datetime, timezone

TYPE_WEIGHT = {"auth_bypass": 40, "sqli": 38, "file_upload": 36,
               "privilege_escalation": 34, "stored_xss": 30,
               "content_disclosure": 12}
AUTH_WEIGHT = {"unauthenticated": 25, "subscriber": 18,
               "contributor": 6, "admin": 0}

def score_plugin(p):
    s = TYPE_WEIGHT.get(p["type"], 10) + AUTH_WEIGHT.get(p["auth"], 0)
    s += min(p["installs"] // 10000, 12)
    if p["locally_proven"]:
        s += 10
    return s

def plugin_verdict(p):
    """Scope/duplicate gates first: a high score never overrides them.
    This encodes the expensive lesson that out-of-scope or duplicate
    reports waste effort and can trigger submission bans."""
    if p["patched_upstream"]:
        return "DROP", "Already patched upstream; re-test latest version before any report."
    if p["duplicate_found"]:
        return "DROP", "Duplicate already published; do not submit."
    if not p["in_scope"]:
        return "PARK", "Outside bounty scope; keep as research note, do not submit."
    if not p["locally_proven"]:
        return "PROVE", "In scope but not locally proven yet; build a local PoC first."
    return "SUBMIT-READY", "In scope, locally proven, no duplicate found."

def classify_reply(r):
    b = (r["subject"] + " " + r["body"]).lower()
    if "bounced" in b or "does not exist" in b:
        return "bounce", "P3", "Remove address from list; never resend."
    if "automated acknowledgement" in b or "do not reply" in b:
        return "auto-ack", "P3", "Wait for a human reply; do not answer the robot."
    if "internal security team" in b or "do not outsource" in b:
        return "decline", "P3", "Log the decline and stop contacting them."
    if "sample report" in b:
        return "sample-request", "P1", "Send the illustrative sample report, labelled as example data."
    if "too much" in b or "upfront" in b:
        return "price-objection", "P1", "Offer the $20 booking deposit or 50/50 split; never drop below the floor without owner approval."
    if "interesting" in b or "how fast" in b or "cost" in b:
        return "interested", "P0", "Reply today with price, deposit terms and start time, tailored to their pain point."
    return "unknown", "P2", "Read in full and classify manually."

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plugins", default="examples/plugins.json")
    ap.add_argument("--replies", default="examples/replies.json")
    ap.add_argument("--out", default="output")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    state_path = os.path.join(args.out, "state.json")
    state = json.load(open(state_path)) if os.path.exists(state_path) else {"processed": [], "runs": 0}
    seen = set(state["processed"])

    plugins = json.load(open(args.plugins))["plugins"]
    replies = json.load(open(args.replies))["replies"]

    plugin_rows, reply_rows, new_ids = [], [], []
    for p in plugins:
        verdict, why = plugin_verdict(p)
        plugin_rows.append({**p, "score": score_plugin(p), "verdict": verdict,
                            "next_action": why, "is_new": p["id"] not in seen})
        new_ids.append(p["id"])
    for r in replies:
        intent, prio, action = classify_reply(r)
        reply_rows.append({**r, "intent": intent, "priority": prio,
                           "next_action": action, "is_new": r["id"] not in seen})
        new_ids.append(r["id"])

    plugin_rows.sort(key=lambda x: -x["score"])
    reply_rows.sort(key=lambda x: x["priority"])

    state["processed"] = sorted(seen | set(new_ids))
    state["runs"] += 1
    state["last_run"] = datetime.now(timezone.utc).isoformat()
    json.dump(state, open(state_path, "w"), indent=2)

    tasks = {"generated": state["last_run"], "run": state["runs"],
             "plugins": plugin_rows, "replies": reply_rows}
    json.dump(tasks, open(os.path.join(args.out, "tasks.json"), "w"), indent=2)

    lines = [f"# ClawTriage report — run {state['runs']}", "",
             "Demo data is fictional. Nothing below was sent or submitted.", "",
             "## Plugin findings, highest score first", ""]
    for p in plugin_rows:
        lines.append(f"- **{p['verdict']}** ({p['score']}) {p['name']} {p['version']} — {p['finding']}")
        lines.append(f"  - Next: {p['next_action']}")
    lines += ["", "## Client replies, most urgent first", ""]
    for r in reply_rows:
        lines.append(f"- **{r['priority']} {r['intent']}** — {r['from']}: \"{r['body'][:90]}...\"")
        lines.append(f"  - Next: {r['next_action']}")
    ready = [p for p in plugin_rows if p["verdict"] == "SUBMIT-READY"]
    hot = [r for r in reply_rows if r["priority"] in ("P0", "P1")]
    lines += ["", "## Morning summary", "",
              f"- Submit-ready findings: {len(ready)} ({', '.join(p['name'] for p in ready) or 'none'})",
              f"- Replies needing action today: {len(hot)}",
              f"- Parked/dropped to protect the account: {sum(1 for p in plugin_rows if p['verdict'] in ('PARK','DROP'))}",
              "- Human approval is required before sending any reply or report."]
    report = "\n".join(lines) + "\n"
    open(os.path.join(args.out, "report.md"), "w").write(report)
    print(report)
    print(f"[state] run={state['runs']} processed={len(state['processed'])} "
          f"new={sum(1 for i in new_ids if i not in seen)}", file=sys.stderr)

if __name__ == "__main__":
    main()
