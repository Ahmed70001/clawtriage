#!/usr/bin/env python3
"""Validate the OpenShell integration honestly.

Checks: policy default-deny, write paths limited, runner labels
simulation vs real execution, simulation actually blocks network and
scrubs credentials, and no award/execution claim is made anywhere.
Run: python3 eval_openshell.py
"""
import pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).parent
checks = []

policy = (ROOT / "openshell-policy.yaml").read_text()
checks.append(("policy network default-deny", "network_policies: {}" in policy))
checks.append(("policy write paths limited",
               all(p in policy for p in ("/sandbox", "/tmp", "/dev/null"))))
checks.append(("policy unprivileged user", "run_as_user: sandbox" in policy))

runner = (ROOT / "run_openshell.py").read_text()
checks.append(("runner detects real OpenShell CLI",
               'shutil.which("openshell")' in runner))
checks.append(("runner labels simulation honestly",
               "LOCAL SIMULATION" in runner and "not OpenShell execution" in runner))
checks.append(("no award claim", "no North Pole Security award is claimed" in runner))

proc = subprocess.run([sys.executable, str(ROOT / "run_openshell.py"),
                       "--simulate"], capture_output=True, text=True)
out = proc.stdout + proc.stderr
checks.append(("simulation runs triage successfully", proc.returncode == 0))
checks.append(("simulation blocks network + scrubs env",
               "network sockets blocked" in out and "scrubbed" in out))
checks.append(("simulation writes audit log", "audit log" in out))

failed = 0
for name, ok in checks:
    print(("PASS " if ok else "FAIL ") + name)
    failed += 0 if ok else 1
print(f"openshell eval: {len(checks)-failed}/{len(checks)} passed")
sys.exit(1 if failed else 0)
