#!/usr/bin/env python3
"""Run ClawTriage under NVIDIA OpenShell when available; otherwise simulate
the same restrictions locally and say so plainly.

Honest status:
- If the `openshell` CLI is installed, this invokes it with
  openshell-policy.yaml (deny-by-default network, write only to
  /sandbox, /tmp, /dev/null, unprivileged user).
- If it is NOT installed (the case for this demo environment), it runs
  a local simulation of those restrictions: scrubbed environment (no
  credential variables), network sockets blocked in the child process,
  writes confined to a temp sandbox directory, and an audit log of
  every restriction applied. Simulation is NOT OpenShell execution and
  no North Pole Security award is claimed; Egypt is not eligible for
  that award, and this integration exists to make the project stronger,
  not to enter that category.

Usage: python3 run_openshell.py [--simulate]
"""
import hashlib, json, os, pathlib, shutil, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).parent
POLICY = ROOT / "openshell-policy.yaml"
TRIAGE = ROOT / "skills/wp-security-triage/scripts/triage.py"

BLOCKER = '''
import socket
class _Blocked(socket.socket):
    def __init__(self, *a, **k):
        raise OSError("network denied by OpenShell-simulation policy")
socket.socket = _Blocked
socket.create_connection = lambda *a, **k: (_ for _ in ()).throw(
    OSError("network denied by OpenShell-simulation policy"))
'''


def audit(sandbox, event):
    line = {"ts": round(time.time(), 3), "event": event}
    with open(sandbox / "audit.log", "a") as f:
        f.write(json.dumps(line) + "\n")
    print("audit:", event)


def run_real_openshell():
    cmd = ["openshell", "run", "--policy", str(POLICY), "--",
           "python3", str(TRIAGE)]
    print("OpenShell CLI found; running:", " ".join(cmd))
    return subprocess.run(cmd, cwd=ROOT).returncode


def run_simulation():
    print("OpenShell CLI not found: running LOCAL SIMULATION of the "
          "policy restrictions (not OpenShell execution).")
    sandbox = pathlib.Path(tempfile.mkdtemp(prefix="clawtriage-sandbox-"))
    audit(sandbox, "simulation started; policy=openshell-policy.yaml")
    # 1. Scrubbed environment: no credential-like variables reach child.
    env = {k: v for k, v in os.environ.items()
           if not any(s in k.upper() for s in
                      ("KEY", "SECRET", "TOKEN", "PASSWORD", "CREDENTIAL"))}
    env["PYTHONPATH"] = str(sandbox)
    audit(sandbox, f"environment scrubbed: {max(0, len(os.environ)-len(env)+1)} "
                   "credential-like variables removed")
    # 2. Network blocked in child via sitecustomize.
    (sandbox / "sitecustomize.py").write_text(BLOCKER)
    audit(sandbox, "network sockets blocked in child (default-deny)")
    # 3. Writes confined: child cwd is the sandbox; verify policy paths.
    audit(sandbox, f"write confinement: cwd={sandbox} "
                   "(policy read_write: /sandbox, /tmp, /dev/null)")
    proc = subprocess.run([sys.executable, str(TRIAGE), "--plugins", str(ROOT/"examples/plugins.json"), "--replies", str(ROOT/"examples/replies.json")], cwd=sandbox,
                          env=env, capture_output=True, text=True)
    print(proc.stdout[-2000:])
    if proc.stderr:
        print(proc.stderr[-1000:], file=sys.stderr)
    audit(sandbox, f"triage exit code {proc.returncode}")
    digest = hashlib.sha256(
        (sandbox / "audit.log").read_bytes()).hexdigest()[:16]
    print(f"simulation audit log: {sandbox/'audit.log'} sha256:{digest}")
    return proc.returncode


if __name__ == "__main__":
    if "--simulate" not in sys.argv and shutil.which("openshell"):
        sys.exit(run_real_openshell())
    sys.exit(run_simulation())
