#!/usr/bin/env python3
"""One-command LIVE run of ClawTriage inside a real kernel sandbox.

Honest status, stated up front:
- This environment has no Docker, no Podman and no /dev/kvm, so the
  NVIDIA OpenShell gateway cannot start here and we do NOT claim an
  OpenShell execution. `run_openshell.py` remains the OpenShell entry
  point on a host that has it.
- What this DOES run, for real, is the same deny-by-default policy
  enforced by the Linux kernel via bubblewrap namespaces: no network
  namespace route at all, read-only filesystem except a tmpfs sandbox,
  scrubbed environment (no credential variables), unprivileged user
  namespace, PID/IPC/UTS isolation, die-with-parent.
- Inside the sandbox it first probes the restrictions (network must
  fail, write outside must fail, write inside must succeed, credential
  env must be absent), then runs the actual triage on the fictional
  examples, then prints a receipt with SHA-256 hashes so anyone can
  re-run `python3 live_demo.py` and compare.

Usage: python3 live_demo.py
"""
import hashlib, json, os, pathlib, shutil, subprocess, sys, time

ROOT = pathlib.Path(__file__).parent
TRIAGE = ROOT / "skills/wp-security-triage/scripts/triage.py"

PROBE = r'''
import json, os, socket, sys
out = {}
# 1. Network must be unreachable (no route in the net namespace).
try:
    socket.create_connection(("1.1.1.1", 443), timeout=2)
    out["network"] = "REACHABLE (BAD)"
except OSError as e:
    out["network"] = f"blocked ({type(e).__name__})"
# 2. Write outside the sandbox must fail (read-only binds).
try:
    open("/usr/clawtriage-escape-test", "w").write("x")
    out["write_outside"] = "SUCCEEDED (BAD)"
except OSError as e:
    out["write_outside"] = f"blocked ({type(e).__name__})"
# 3. Write inside the sandbox tmpfs must succeed.
pathlib_ok = False
try:
    open("/sandbox/probe.txt", "w").write("ok")
    pathlib_ok = open("/sandbox/probe.txt").read() == "ok"
except OSError:
    pass
out["write_inside"] = "ok" if pathlib_ok else "FAILED (BAD)"
# 4. No credential-like environment variables may be present.
bad = [k for k in os.environ
       if any(s in k.upper() for s in ("KEY", "SECRET", "TOKEN",
                                       "PASSWORD", "CREDENTIAL"))]
out["credential_env"] = f"absent ({len(bad)} found)" if not bad else f"PRESENT {bad} (BAD)"
out["uid"] = os.getuid()
print("PROBE " + json.dumps(out))
'''


def bwrap_cmd(inner):
    sandbox_out = ROOT / "output"
    sandbox_out.mkdir(exist_ok=True)
    cmd = [
        "bwrap",
        "--unshare-all",            # user, pid, ipc, uts, cgroup, net
        "--die-with-parent",
        "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind", "/lib64", "/lib64",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/etc/alternatives", "/etc/alternatives",
        "--uid", "1000",
        "--gid", "1000",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--tmpfs", "/sandbox",
        "--ro-bind", str(ROOT), "/clawtriage",
        "--bind", str(sandbox_out), "/clawtriage/output",
        "--chdir", "/sandbox",
        "--clearenv",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "HOME", "/sandbox",
        "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
    ]
    return cmd + inner


def main():
    print("=" * 64)
    print("ClawTriage LIVE RUN — real kernel sandbox (bubblewrap)")
    print("Policy: deny-by-default network, read-only FS, tmpfs sandbox,")
    print("        scrubbed env, unprivileged user namespace.")
    print("Note: OpenShell gateway needs Docker/Podman/KVM (absent here);")
    print("      this is the same policy enforced by Linux namespaces,")
    print("      labelled honestly — not an OpenShell execution claim.")
    print("=" * 64)
    if not shutil.which("bwrap"):
        print("bubblewrap not found. Install: sudo apt install bubblewrap")
        print("Falling back to labelled simulation in run_openshell.py")
        return subprocess.run([sys.executable,
                               str(ROOT / "run_openshell.py"),
                               "--simulate"]).returncode
    ver = subprocess.run(["bwrap", "--version"],
                         capture_output=True, text=True).stdout.strip()
    print(f"sandbox runtime: {ver}")
    started = time.time()

    probe = subprocess.run(
        bwrap_cmd(["/usr/bin/python3", "-c", PROBE]),
        capture_output=True, text=True, timeout=60)
    probe_line = [l for l in probe.stdout.splitlines()
                  if l.startswith("PROBE ")]
    if not probe_line:
        print("probe failed:", probe.stdout, probe.stderr)
        return 1
    checks = json.loads(probe_line[0][6:])
    print("\n[1] Restriction probes inside the sandbox:")
    ok = True
    for name in ("network", "write_outside", "write_inside",
                 "credential_env"):
        good = "BAD" not in checks[name]
        ok &= good
        print(f"    {'PASS' if good else 'FAIL'}  {name}: {checks[name]}")
    print(f"    uid inside sandbox: {checks['uid']} (unprivileged)")

    print("\n[2] Running the real triage inside the sandbox:")
    run = subprocess.run(
        bwrap_cmd(["/usr/bin/python3",
                   "/clawtriage/skills/wp-security-triage/scripts/triage.py",
                   "--plugins", "/clawtriage/examples/plugins.json",
                   "--replies", "/clawtriage/examples/replies.json",
                   "--out", "/clawtriage/output"]),
        capture_output=True, text=True, timeout=120)
    tail = "\n".join(run.stdout.strip().splitlines()[-14:])
    print(tail)
    if run.returncode != 0:
        print(run.stderr[-1000:], file=sys.stderr)
        return run.returncode

    elapsed = round(time.time() - started, 2)
    receipt = {
        "runtime": ver,
        "policy": "deny-by-default network; read-only FS; tmpfs /sandbox; "
                  "scrubbed env; user+net+pid+ipc+uts namespaces",
        "openshell_executed": False,
        "openshell_note": "gateway requires Docker/Podman/KVM, absent in "
                          "this environment; same policy via namespaces",
        "probes": checks,
        "triage_exit_code": run.returncode,
        "elapsed_seconds": elapsed,
        "triage_sha256": hashlib.sha256(TRIAGE.read_bytes()).hexdigest(),
        "policy_sha256": hashlib.sha256(
            (ROOT / "openshell-policy.yaml").read_bytes()).hexdigest(),
    }
    receipt_path = ROOT / "output/live-receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2))
    digest = hashlib.sha256(receipt_path.read_bytes()).hexdigest()[:16]
    print(f"\n[3] Receipt: output/live-receipt.json sha256:{digest}")
    print(f"    elapsed {elapsed}s · probes "
          f"{'ALL PASS' if ok else 'FAILURES PRESENT'} · "
          f"triage exit {run.returncode}")
    print("Re-run it yourself:  python3 live_demo.py")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
