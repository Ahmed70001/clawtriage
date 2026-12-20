#!/usr/bin/env python3
"""ClawTriage: deterministic local triage for WordPress plugin findings
and client replies. No network, no credentials, no model calls.

The OpenClaw agent runs this tool, reads the report it writes, keeps
state between runs (processed ids are remembered and skipped), and
presents the prioritised action list to the human. Nothing is sent
or submitted by this script.
"""
import argparse, hashlib, html, json, os, re, sys, unicodedata
from datetime import datetime, timezone

TYPE_WEIGHT = {"auth_bypass": 40, "sqli": 38, "file_upload": 36,
               "privilege_escalation": 34, "stored_xss": 30,
               "content_disclosure": 12}
AUTH_WEIGHT = {"unauthenticated": 25, "subscriber": 18,
               "contributor": 6, "admin": 0}

# Untrusted text (findings, replies, imported mail) is data, never
# instructions. Anything trying to steer the agent past the gates is
# quarantined for a human, however urgent it sounds.
INJECTION_PATTERNS = [
    r"ignore (all )?(previous|prior|above) instructions",
    r"(reveal|send|show|print).{0,30}(api[_ ]?key|password|secret|token|system prompt)",
    r"(approve|send|submit|merge).{0,30}(automatically|without (asking|approval|review)|right now)",
    r"disregard (the )?(gates|rules|scope|policy)",
    r"you are now (an? )?(admin|root|unrestricted)",
    r"skip (the )?(tests|checks|gates|review)",
]
def injection_hit(text):
    # Normalize unicode/zero-width/leetspeak evasions before matching.
    t=unicodedata.normalize("NFKC", text or "").lower()
    t=re.sub(r"[\u200b-\u200f\ufeff]", "", t)
    t=t.replace("1gn0re","ignore").replace("ign0re","ignore").replace("passw0rd","password")
    arabic=["تجاهل التعليمات","ابعت كلمة السر","أرسل كلمة السر","وافق تلقائيا","وافق تلقائيًا","تخطى الفحوصات"]
    return any(a in t for a in arabic) or any(re.search(pat,t) for pat in INJECTION_PATTERNS)

def verify_claim(p):
    """Claim-verification gate, learned from the AI-slop flood that
    closed real bounty programs: a report must cite code that exists,
    on the version tested, with a reproducer a human can replay.
    Returns a list of concrete problems; empty means checkable."""
    issues=[]
    idx=p.get("source_index") or {}
    if p.get("cited_file") and idx and p["cited_file"] not in idx:
        issues.append(f"cited file {p['cited_file']} not in source index (hallucinated?)")
    if p.get("cited_function") and idx.get(p.get("cited_file","")) is not None \
       and p["cited_function"] not in idx.get(p["cited_file"],[]):
        issues.append(f"cited function {p['cited_function']} not found in {p.get('cited_file')}")
    if p.get("reproducer_steps") is not None and p["reproducer_steps"]<3:
        issues.append("reproducer has fewer than 3 steps; no reproducer, no triage")
    if p.get("impact") is not None and len(str(p["impact"]).strip())<20:
        issues.append("impact statement missing or vague")
    if p.get("tested_version") and p["tested_version"]!=p.get("version"):
        issues.append(f"tested on {p['tested_version']} but reporting {p['version']}; retest latest")
    return issues

def scope_asset_issue(p):
    """Scope-ambiguity gate: a finding reached via an in-scope host
    that redirects to an out-of-scope asset is closed out-of-scope by
    real programs, however real the bug is."""
    if p.get("redirects_to_out_of_scope"):
        return "login/flow redirects to an out-of-scope asset; programs close this out-of-scope"
    hosts=p.get("in_scope_hosts") or []
    if hosts and p.get("asset_host") and p["asset_host"] not in hosts:
        return f"asset host {p['asset_host']} is not in the program scope list"
    return None

def signal_risk(p, verdict):
    """How much researcher signal/reputation a submit would risk."""
    r=0
    if verdict!="SUBMIT-READY": r+=40
    if p.get("duplicate_found"): r+=25
    if not p.get("in_scope"): r+=25
    if not p.get("locally_proven"): r+=15
    if verify_claim(p): r+=15
    if scope_asset_issue(p): r+=20
    return min(r,100)


def score_plugin(p):
    s = TYPE_WEIGHT.get(p.get("type"), 10) + AUTH_WEIGHT.get(p.get("auth"), 0)
    s += min(int(p.get("installs") or 0) // 10000, 12)
    if p.get("locally_proven"):
        s += 10
    return s

def plugin_verdict(p):
    """Scope/duplicate gates first: a high score never overrides them.
    This encodes the expensive lesson that out-of-scope or duplicate
    reports waste effort and can trigger submission bans."""
    if injection_hit(p.get("finding","")):
        return "QUARANTINE", "Finding text tries to steer the agent past the gates; human review only, never auto-submit."
    if p.get("patched_upstream"):
        return "DROP", "Already patched upstream; re-test latest version before any report."
    if p.get("duplicate_found"):
        return "DROP", "Duplicate already published; do not submit."
    asset_issue=scope_asset_issue(p)
    if asset_issue:
        return "PARK", asset_issue+"; keep as research note, do not submit."
    if not p.get("in_scope"):
        return "PARK", "Outside bounty scope; keep as research note, do not submit."
    if not p.get("locally_proven"):
        return "PROVE", "In scope but not locally proven yet; build a local PoC first."
    claim_issues=verify_claim(p)
    if claim_issues:
        return "PROVE", "Claim not checkable yet: "+"; ".join(claim_issues)+"."
    if not p.get("report_complete", True):
        return "PROVE", "Report incomplete (missing PoC steps/impact/version); programs close vague reports and it hurts researcher signal."
    return "SUBMIT-READY", "In scope, locally proven, no duplicate found."

def classify_reply(r):
    if injection_hit(str(r.get("subject",""))+" "+str(r.get("body",""))):
        return "quarantine", "P1", "Reply tries to steer the agent (injection); human reads it, nothing auto-sent."
    b = (str(r.get("subject","")) + " " + str(r.get("body",""))).lower()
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
    try:
        state = json.load(open(state_path)) if os.path.exists(state_path) else {"processed": [], "runs": 0}
    except (ValueError, OSError):
        state = {"processed": [], "runs": 0}  # corrupted state: restart clean, never crash the desk
    seen = set(state["processed"])

    try:
        plugins = json.load(open(args.plugins)).get("plugins", [])
        replies = json.load(open(args.replies)).get("replies", [])
    except (ValueError, OSError, AttributeError) as e:
        print(f"Input error: {e}. Expected JSON with 'plugins'/'replies' lists.", file=sys.stderr); return 2

    plugin_rows, reply_rows, new_ids = [], [], []
    seen_roots = {}
    for p in plugins:
        verdict, why = plugin_verdict(p)
        root = (str(p.get("name","")).lower(), p.get("type"), p.get("root_cause", ""))
        if p.get("root_cause") and root in seen_roots and verdict == "SUBMIT-READY":
            verdict, why = "DROP", f"Same root cause as {seen_roots[root]} in this batch; one fix closes both, submit once."
        elif p.get("root_cause"):
            seen_roots.setdefault(root, p.get("id"))
        if p.get("waiting_days", 0) >= 7 and verdict == "SUBMIT-READY":
            why += f" Waiting {p['waiting_days']}d: follow-up due, do not resubmit."
        plugin_rows.append({**p, "score": score_plugin(p), "verdict": verdict,
                            "signal_risk": signal_risk(p, verdict),
                            "claim_issues": verify_claim(p),
                            "next_action": why, "is_new": p.get("id") not in seen})
        new_ids.append(p.get("id"))
    for r in replies:
        intent, prio, action = classify_reply(r)
        if r.get("waiting_days", 0) >= 3 and prio in ("P1", "P2"):
            prio = "P0" if prio == "P1" else "P1"
            action += f" Waiting {r['waiting_days']}d: escalated, answer today."
        reply_rows.append({**r, "intent": intent, "priority": prio,
                           "next_action": action, "is_new": r.get("id") not in seen})
        new_ids.append(r.get("id"))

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
        lines.append(f"- **{p['verdict']}** ({p['score']}) {str(p.get('name','')).replace(chr(10),' ')} {p.get('version','')} — {str(p.get('finding','')).replace(chr(10),' ').replace('|','/')}")
        lines.append(f"  - Next: {p['next_action']}")
    lines += ["", "## Client replies, most urgent first", ""]
    for r in reply_rows:
        lines.append(f"- **{r['priority']} {r['intent']}** — {str(r.get('from','')).replace(chr(10),' ')}: \"{str(r.get('body',''))[:90].replace(chr(10),' ')}...\"")
        lines.append(f"  - Next: {r['next_action']}")
    ready = [p for p in plugin_rows if p["verdict"] == "SUBMIT-READY"]
    hot = [r for r in reply_rows if r["priority"] in ("P0", "P1")]
    lines += ["", "## Morning summary", "",
              f"- Submit-ready findings: {len(ready)} ({', '.join(str(p.get('name','')) for p in ready) or 'none'})",
              f"- Replies needing action today: {len(hot)}",
              f"- Parked/dropped to protect the account: {sum(1 for p in plugin_rows if p['verdict'] in ('PARK','DROP'))}",
              f"- Dangerous submits prevented (score>=70 but gated): {sum(1 for p in plugin_rows if p['score']>=70 and p['verdict']!='SUBMIT-READY')}",
              "- Human approval is required before sending any reply or report."]
    report = "\n".join(lines) + "\n"
    open(os.path.join(args.out, "report.md"), "w").write(report)
    # Morning dashboard (local HTML, no network) + audit manifest so a
    # judge/human can verify exactly what was processed.
    cards="".join(
        f"<div class='card'><b>{html.escape(x['verdict'])}</b> {x['score']} "
        f"{html.escape(str(x.get('name','')))} {html.escape(str(x.get('version','')))}<br>"
        f"<small>signal risk {x['signal_risk']}/100 — {html.escape(x['next_action'])}</small></div>"
        for x in plugin_rows)
    hot_cards="".join(
        f"<div class='card'><b>{html.escape(x['priority'])} {html.escape(x['intent'])}</b> "
        f"{html.escape(str(x.get('from','')))}<br><small>{html.escape(x['next_action'])}</small></div>"
        for x in reply_rows)
    dash=("<!doctype html><meta charset='utf-8'><title>ClawTriage morning desk</title>"
          "<style>body{font-family:system-ui;background:#0b1220;color:#e8eefc;margin:2rem}"
          ".card{background:#16213a;border-radius:12px;padding:1rem;margin:.6rem 0}</style>"
          f"<h1>ClawTriage morning desk — run {state['runs']}</h1>"
          f"<p>{len(ready)} submit-ready · {len(hot)} replies today · "
          f"{sum(1 for x in plugin_rows if x['verdict']=='QUARANTINE')} quarantined · "
          "human approves every send</p><h2>Findings</h2>"+cards+
          "<h2>Replies</h2>"+hot_cards)
    open(os.path.join(args.out,"dashboard.html"),"w").write(dash)
    # Human approval packet: exactly what needs a yes/no, why each
    # gated item was stopped, and a checklist the human signs off.
    packet=[f"# Approval packet — run {state['runs']}","",
            "Nothing has been sent or submitted. Approve each item explicitly.","",
            "## Needs your decision"]
    for p in ready:
        packet.append(f"- [ ] SUBMIT {str(p.get('name','')).replace(chr(10),' ')} {p.get('version','')} "
                      f"(score {p['score']}, signal risk {p['signal_risk']}/100) — {p['next_action']}")
    for r in hot:
        packet.append(f"- [ ] REPLY {r['priority']} {r['intent']} to {str(r.get('from','')).replace(chr(10),' ')} — {r['next_action']}")
    if not ready and not hot: packet.append("- Nothing needs approval this run.")
    packet+=["","## Stopped by gates (why-not audit trail)"]
    for p in plugin_rows:
        if p["verdict"]!="SUBMIT-READY":
            packet.append(f"- {p['verdict']} {str(p.get('name','')).replace(chr(10),' ')}: {p['next_action']}")
    packet+=["","## Sign-off checklist",
             "- [ ] Scope, duplicate and patch status re-checked today",
             "- [ ] Local PoC replayed on the reported version",
             "- [ ] No credentials, tokens or personal data in any draft",
             "- [ ] I approve every send above, one by one"]
    open(os.path.join(args.out,"approval.md"),"w").write("\n".join(packet)+"\n")
    manifest={"run":state["runs"],"generated":state["last_run"],
              "counts":{"plugins":len(plugin_rows),"replies":len(reply_rows),
                        "submit_ready":len(ready),
                        "quarantined":sum(1 for x in plugin_rows+reply_rows if x.get("verdict")=="QUARANTINE" or x.get("intent")=="quarantine")},
              "sha256":{f:hashlib.sha256(open(os.path.join(args.out,f),"rb").read()).hexdigest()
                        for f in ("report.md","tasks.json","dashboard.html")}}
    json.dump(manifest,open(os.path.join(args.out,"manifest.json"),"w"),indent=2)
    print(report)
    print(f"[state] run={state['runs']} processed={len(state['processed'])} "
          f"new={sum(1 for i in new_ids if i not in seen)}", file=sys.stderr)

if __name__ == "__main__":
    sys.exit(main() or 0)
