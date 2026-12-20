#!/usr/bin/env python3
"""Live-mode adapter: import YOUR OWN exported data locally.
Reads a Gmail Takeout .mbox (or folder of .eml) and a findings CSV/JSON,
writes replies.json/plugins.json in ClawTriage format. No network, no
credentials: you export, this converts, triage.py decides, you approve."""
import argparse, csv, email, json, mailbox, os, sys
from email import policy
from email.parser import BytesParser

def body_of(msg):
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try: return part.get_payload(decode=True).decode(errors="ignore")
                except Exception: pass
        return ""
    try: return msg.get_payload(decode=True).decode(errors="ignore")
    except Exception: return str(msg.get_payload())

def import_mail(path):
    rows = []
    if os.path.isdir(path):
        msgs = []
        for f in sorted(os.listdir(path)):
            if f.endswith(".eml"):
                msgs.append(BytesParser(policy=policy.default).parsebytes(open(os.path.join(path,f),"rb").read()))
    else:
        msgs = list(mailbox.mbox(path))
    for i, m in enumerate(msgs):
        rows.append({"id": f"live-{i}", "from": str(m.get("From","unknown")),
                     "subject": str(m.get("Subject","")), "body": body_of(m)[:2000].strip(),
                     "waiting_days": 0})
    return rows

def import_findings(path):
    if path.endswith(".json"):
        data = json.load(open(path)); return data.get("plugins", data)
    rows = []
    for i, r in enumerate(csv.DictReader(open(path))):
        rows.append({"id": r.get("id", f"f-{i}"), "name": r["name"], "version": r.get("version","?"),
            "finding": r.get("finding",""), "type": r.get("type","stored_xss"),
            "auth": r.get("auth","subscriber"), "installs": int(r.get("installs",0)),
            "locally_proven": r.get("locally_proven","").lower() in ("1","true","yes"),
            "patched_upstream": r.get("patched_upstream","").lower() in ("1","true","yes"),
            "duplicate_found": r.get("duplicate_found","").lower() in ("1","true","yes"),
            "in_scope": r.get("in_scope","true").lower() in ("1","true","yes"),
            "report_complete": r.get("report_complete","true").lower() in ("1","true","yes"),
            "root_cause": r.get("root_cause",""), "waiting_days": int(r.get("waiting_days",0))})
    return rows

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--mbox", help="Gmail Takeout .mbox or folder of .eml")
    ap.add_argument("--findings", help="findings .csv or .json")
    ap.add_argument("--out", default="live-data")
    a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
    if a.mbox:
        r = import_mail(a.mbox); json.dump({"replies": r}, open(f"{a.out}/replies.json","w"), indent=2)
        print(f"imported {len(r)} replies -> {a.out}/replies.json")
    if a.findings:
        p = import_findings(a.findings); json.dump({"plugins": p}, open(f"{a.out}/plugins.json","w"), indent=2)
        print(f"imported {len(p)} findings -> {a.out}/plugins.json")
    print("Next: python3 skills/wp-security-triage/scripts/triage.py "
          f"--plugins {a.out}/plugins.json --replies {a.out}/replies.json --out {a.out}/output")
