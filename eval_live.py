#!/usr/bin/env python3
"""Prove live-mode adapter on synthetic export data (no real inbox)."""
import json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from import_live import import_mail, import_findings
checks = []
with tempfile.TemporaryDirectory() as d:
    mbox = os.path.join(d, "in.mbox")
    open(mbox, "w").write(
        "From a@x Mon Dec 20 2026\nFrom: client@example.com\nSubject: Interested\n\n"
        "Interesting, how fast can you start and what is the cost?\n\n"
        "From b@x Mon Dec 20 2026\nFrom: robot@example.com\nSubject: Ack\n\n"
        "Automated acknowledgement. Do not reply.\n")
    replies = import_mail(mbox)
    checks.append(("mbox import 2 replies", len(replies) == 2))
    csvp = os.path.join(d, "f.csv")
    open(csvp, "w").write("name,version,finding,type,auth,installs,locally_proven,in_scope\n"
                           "DemoPlugin,1.0,SQLi,sqli,unauthenticated,50000,true,true\n")
    findings = import_findings(csvp)
    checks.append(("csv import 1 finding proven", len(findings) == 1 and findings[0]["locally_proven"]))
    json.dump({"replies": replies}, open(f"{d}/replies.json","w"))
    json.dump({"plugins": findings}, open(f"{d}/plugins.json","w"))
    triage = os.path.join(os.path.dirname(os.path.abspath(__file__)), "skills/wp-security-triage/scripts/triage.py")
    out = subprocess.run([sys.executable, triage, "--plugins", f"{d}/plugins.json",
                          "--replies", f"{d}/replies.json", "--out", f"{d}/out"],
                         capture_output=True, text=True)
    checks.append(("live data triages: 1 submit-ready", "Submit-ready findings: 1" in out.stdout))
    checks.append(("live reply classified interested P0", "P0 interested" in out.stdout))
for name, ok in checks: print(("PASS" if ok else "FAIL"), name)
print(f"eval_live: {sum(o for _,o in checks)}/{len(checks)}")
sys.exit(0 if all(o for _,o in checks) else 1)
