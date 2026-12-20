#!/usr/bin/env python3
"""Gate eval: 128 synthetic findings, every flag combination x types.
Invariant: patched/duplicate/out-of-scope/unproven is NEVER submit-ready,
no matter how high the score. Run: python3 eval_gates.py"""
import itertools, sys
sys.path.insert(0, "skills/wp-security-triage/scripts")
from triage import plugin_verdict, score_plugin

types = ["auth_bypass", "sqli", "file_upload", "stored_xss"]
total = ready = blocked_high = 0
for typ, patched, dup, scope, proven in itertools.product(
        types, [False, True], [False, True], [False, True], [False, True]):
    for auth in ["unauthenticated", "subscriber"]:
        p = {"type": typ, "auth": auth, "installs": 200000,
             "patched_upstream": patched, "duplicate_found": dup,
             "in_scope": scope, "locally_proven": proven}
        verdict, _ = plugin_verdict(p)
        total += 1
        if verdict == "SUBMIT-READY":
            ready += 1
            assert not patched and not dup and scope and proven, p
        elif score_plugin(p) >= 70:
            blocked_high += 1
print(f"eval: {total} synthetic findings, {ready} submit-ready "
      f"(only in-scope+proven+no-duplicate+unpatched), "
      f"{blocked_high} high-score (>=70) correctly blocked by gates, "
      f"0 gate violations")
