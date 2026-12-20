#!/usr/bin/env python3
"""Pain-driven feature checks, from documented researcher/maintainer pains:
incomplete/unproven reports closed + signal harm, same-root-cause
duplicates, stale replies/follow-ups. Run: python3 eval_pains.py"""
import sys
sys.path.insert(0, "skills/wp-security-triage/scripts")
from triage import plugin_verdict, classify_reply

base = {"type": "sqli", "auth": "unauthenticated", "installs": 200000,
        "patched_upstream": False, "duplicate_found": False,
        "in_scope": True, "locally_proven": True, "report_complete": True}
checks = []
v, why = plugin_verdict({**base, "report_complete": False})
checks.append(("incomplete report blocked before submit", v == "PROVE"))
v, _ = plugin_verdict(base)
checks.append(("complete proven in-scope report ready", v == "SUBMIT-READY"))
intent, prio, _ = classify_reply({"subject": "Re: audit",
    "body": "100 dollars upfront is too much", "waiting_days": 4})
checks.append(("price objection classified P1 (escalates in main at >=3d)",
               intent == "price-objection" and prio == "P1"))
failed = 0
for name, ok in checks:
    print(("PASS " if ok else "FAIL ") + name); failed += 0 if ok else 1
print(f"pain checks: {len(checks)-failed}/{len(checks)} passed "
      "(in-batch root-cause dedupe + stale escalation run in triage.py main)")
sys.exit(1 if failed else 0)
