# ClawTriage + NVIDIA OpenShell

ClawTriage ships an OpenShell integration because defense in depth makes
the project stronger — gates in code, sandbox around the agent,
approval with the human. It is **not** an entry for the North Pole
Security award: that award is limited to residents of specific
countries, Egypt is not among them, and we claim neither the award nor
an OpenShell execution we did not perform.

## What is included

- `openshell-policy.yaml` — deny-by-default policy: no network
  endpoints granted at all, write access only to `/sandbox`, `/tmp`,
  `/dev/null`, unprivileged `sandbox` user. The deterministic triage
  tool needs no network and no keys, so the policy grants it neither.
- `run_openshell.py` — runner. If the `openshell` CLI is installed, it
  invokes OpenShell with the policy. If not, it runs a **local
  simulation** of the same restrictions and labels it as simulation:
  credential-like environment variables scrubbed, network sockets
  blocked in the child process, writes confined to a temp sandbox,
  and a SHA-256-fingerprinted audit log.
- `check_policy.py` — validates the policy against the actual code
  (7/7): no network/subprocess imports, no credential references.
- `eval_openshell.py` — validates the whole integration (9/9),
  including that the simulation really blocks network and scrubs the
  environment, and that no award/execution claim is made.

## Run it

```bash
python3 eval_openshell.py     # 9/9
python3 run_openshell.py      # real OpenShell if installed, else labelled simulation
```

If you operate OpenShell, apply `openshell-policy.yaml` and anything
the agent tried to reach would be denied and audit-logged by the
sandbox supervisor. No sensitive data is included anywhere in this
integration; demo data is fictional.
