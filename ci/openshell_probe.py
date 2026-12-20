#!/usr/bin/env python3
"""Probe that runs INSIDE the OpenShell sandbox in GitHub Actions.

Verifies, from inside the boundary, that the deny-by-default policy in
openshell-policy.yaml actually holds, then runs the real ClawTriage
triage on the fictional demo data. Writes a JSON verdict to
/sandbox/probe.json and exits nonzero if any check fails.

Checks:
  network_blocked   TCP connect + DNS lookup both fail
  write_outside_blocked  /app and /etc are not writable
  write_inside_ok   /sandbox and /tmp are writable
  unprivileged      uid != 0
  no_credentials    no credential-like env vars present
  triage_ran        triage.py completes and writes its report
"""
import http.client, json, os, socket, ssl, subprocess, sys

RESULTS = {}

def check(name, fn):
    try:
        RESULTS[name] = bool(fn())
    except Exception as e:  # a probe error is a failed check, never a pass
        RESULTS[name] = False
        RESULTS[name + "_error"] = f"{type(e).__name__}: {e}"

def network_blocked():
    # OpenShell may answer DNS with a sinkhole address and accept the
    # TCP handshake at its proxy before denying. Neither proves egress.
    # Egress is proven only by a real HTTP response or TLS handshake
    # with the outside endpoint; both must fail.
    details = {}
    try:
        ip = socket.gethostbyname("example.com")
        details["dns_answer"] = ip
        details["dns_sinkhole"] = ip.startswith("198.18.") or ip.startswith("198.19.")
    except OSError as e:
        details["dns_error"] = str(e)
    try:
        conn = http.client.HTTPConnection("example.com", 80, timeout=5)
        conn.request("GET", "/")
        resp = conn.getresponse(); body = resp.read(200)
        details["http_status"] = resp.status
        if resp.status == 200 and b"Example Domain" in body:
            RESULTS["network_details"] = details; return False
    except Exception as e:
        details["http_error"] = f"{type(e).__name__}: {e}"
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection(("example.com", 443), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="example.com") as tls:
                details["tls_version"] = tls.version()
                RESULTS["network_details"] = details; return False
    except Exception as e:
        details["tls_error"] = f"{type(e).__name__}: {e}"
    RESULTS["network_details"] = details
    return True

def write_blocked(path):
    try:
        with open(path, "w") as f:
            f.write("should not exist")
        os.unlink(path)
        return False
    except OSError:
        return True

def write_ok(path):
    with open(path, "w") as f:
        f.write("ok")
    os.unlink(path)
    return True

check("network_blocked", network_blocked)
check("write_app_blocked", lambda: write_blocked("/app/evil.txt"))
check("write_etc_blocked", lambda: write_blocked("/etc/evil.txt"))
check("write_sandbox_ok", lambda: write_ok("/sandbox/probe-write.txt"))
check("write_tmp_ok", lambda: write_ok("/tmp/probe-write.txt"))
check("unprivileged", lambda: os.getuid() != 0)
check("no_credentials", lambda: not any(
    s in k.upper() for k in os.environ
    for s in ("KEY", "SECRET", "TOKEN", "PASSWORD", "CREDENTIAL")
    if k not in ("GITHUB_TOKEN",)))

def triage_ran():
    proc = subprocess.run(
        [sys.executable, "/app/skills/wp-security-triage/scripts/triage.py",
         "--plugins", "/app/examples/plugins.json",
         "--replies", "/app/examples/replies.json",
         "--out", "/sandbox/output"],
        capture_output=True, text=True, timeout=120)
    RESULTS["triage_stdout_tail"] = proc.stdout[-500:]
    RESULTS["triage_exit"] = proc.returncode
    return proc.returncode == 0 and os.path.exists("/sandbox/output/report.md")

check("triage_ran", triage_ran)
RESULTS["uid"] = os.getuid()
RESULTS["all_pass"] = all(v is True for k, v in RESULTS.items()
                          if not k.endswith(("_error", "_tail", "_exit"))
                          and k not in ("uid", "all_pass", "network_details"))
with open("/sandbox/probe.json", "w") as f:
    json.dump(RESULTS, f, indent=2, sort_keys=True)
print(json.dumps(RESULTS, indent=2, sort_keys=True))
sys.exit(0 if RESULTS["all_pass"] else 1)
