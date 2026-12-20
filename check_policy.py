#!/usr/bin/env python3
"""Validate the OpenShell-ready policy against the actual tool code.

Checks (all must pass):
1. Policy denies network by default (no network_policies entries).
2. Policy grants write access only to /sandbox, /tmp, /dev/null.
3. triage.py / eval_gates.py import no network or subprocess modules
   and reference no credential environment variables.
Run: python3 check_policy.py
"""
import pathlib, re, sys

root = pathlib.Path(__file__).parent
policy = (root / "openshell-policy.yaml").read_text()
checks = []

checks.append(("network default-deny (no endpoints granted)",
               "network_policies: {}" in policy))
rw = re.findall(r"read_write:\n((?:    - .+\n)+)", policy)
paths = re.findall(r"- (\S+)", rw[0]) if rw else []
checks.append((f"write paths limited to sandbox/tmp/null ({paths})",
               set(paths) == {"/sandbox", "/tmp", "/dev/null"}))
checks.append(("runs as unprivileged sandbox user",
               "run_as_user: sandbox" in policy))

banned = re.compile(r"^\s*(?:import|from)\s+(socket|urllib|requests|http|subprocess|ftplib|smtplib)\b", re.M)
cred = re.compile(r"(API_KEY|SECRET|TOKEN|PASSWORD)")
for rel in ["skills/wp-security-triage/scripts/triage.py", "eval_gates.py"]:
    src = (root / rel).read_text()
    checks.append((f"{rel}: no network/subprocess imports", not banned.search(src)))
    checks.append((f"{rel}: no credential references", not cred.search(src)))

failed = 0
for name, ok in checks:
    print(("PASS " if ok else "FAIL ") + name)
    failed += 0 if ok else 1
print(f"policy check: {len(checks)-failed}/{len(checks)} passed")
sys.exit(1 if failed else 0)
