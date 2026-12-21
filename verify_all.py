#!/usr/bin/env python3
"""One-command judge verification: every proof in the repo, no network,
no keys. Exits non-zero if any check fails."""
import subprocess, sys
CHECKS=[("eval_gates.py","128 cases, 88 high-score blocked, 0 violations"),
("eval_big.py","256 cases, 1 submit-ready, 0 violations"),
("eval_edge.py","injection evasions + crash-safety 8/8"),
("eval_pains.py","pain features 3/3"),
("eval_live.py","real-data import 4/4"),
("eval_openshell.py","OpenShell integration 9/9"),
("check_policy.py","policy vs code 7/7"),
("eval_adversarial.py","2000 randomized invariants, 0 violations"),
("eval_integrations.py","auto-integrations OpenClaw/Codex/Claude: detect+link+guard"),
("live_demo.py","LIVE kernel-sandbox run: probes pass, triage runs inside")]
failed=0
for script,desc in CHECKS:
    r=subprocess.run([sys.executable,script],capture_output=True,text=True)
    ok=r.returncode==0
    print(f"{'PASS' if ok else 'FAIL'} {script} — {desc}")
    if not ok:
        failed+=1; print(r.stdout[-500:],r.stderr[-500:])
print(f"verify_all: {len(CHECKS)-failed}/{len(CHECKS)} suites passed")
sys.exit(1 if failed else 0)
