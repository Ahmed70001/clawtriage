# ClawTriage — a WordPress security desk in OpenClaw

An OpenClaw skill that turns WordPress plugin security findings and
client inbox replies into one short, honest morning action list — and
stops you wasting effort, or risking a bounty-program submission ban,
on out-of-scope, duplicate, already-patched, unproven, or incomplete
reports.

Built for the OpenClaw Challenge: Round 2 (Workshop Wonders track).
All demo data in `examples/` is fictional.

Demo: `demo.mp4` in this repo (40 seconds, voiceover + sound effects
only, no music). DEV submission:
https://dev.to/mhsecurity/clawtriage-the-openclaw-desk-that-gates-before-it-scores-so-one-wrong-bug-report-cant-ban-my-3edp

## What it does

- **Gates before score.** Scope, duplicate, already-patched, local-proof
  and report-completeness gates run before scoring, so a high score can
  never override them. Out-of-scope findings are parked, duplicates and
  patched findings are dropped, unproven or incomplete reports go back
  for a local PoC / missing details.
- **Same-root-cause dedupe.** Two findings in one batch with the same
  root cause: one fix closes both, so only the first can be
  submit-ready.
- **Follow-up clock, not resubmission.** A submit-ready finding waiting
  7+ days is flagged "follow-up due, do not resubmit"; a P1/P2 client
  reply waiting 3+ days is escalated to answer today.
- **Reply classification.** Interested, price objection, sample
  request, decline, auto-acknowledgement and bounce, each with a
  priority and a concrete next action inside the operator's bounds.
- **Memory.** Processed items are remembered in `output/state.json`,
  so re-runs only surface what is new (`new=0` on the demo re-run).
- **Human approves.** It sends nothing and submits nothing. The
  OpenClaw agent drafts; the human approves every reply and report.

On the fictional demo data: **12 items in, 4 actions out** — 1
submit-ready finding and 3 replies to answer today.

## Proof, not promises

```bash
python3 eval_gates.py    # 128 cases, 88 high-score blocked, 0 violations
python3 eval_pains.py    # incomplete-report gate + pain features, 3/3
python3 check_policy.py  # OpenShell-ready policy vs actual code, 7/7
python3 skills/wp-security-triage/scripts/triage.py
cat output/report.md
python3 skills/wp-security-triage/scripts/triage.py   # again: new=0
```

No model, API keys or network access are required for the demo: the
tool is local and deterministic.

## Defense in depth: an OpenShell-ready policy

The deterministic core needs no network and no keys, so this repo ships
`openshell-policy.yaml`: a deny-by-default NVIDIA OpenShell sandbox
policy granting no network endpoints, write access only to `/sandbox`,
`/tmp` and `/dev/null`, and an unprivileged `sandbox` user.
`check_policy.py` validates it against the actual code (7/7).

Honestly: this policy was authored and locally validated against
OpenShell's policy schema; the demo was not run under OpenShell, and
no North Pole Security award is claimed.

## How OpenClaw fits

`skills/wp-security-triage/SKILL.md` teaches the agent the daily
workflow: run the triage tool, read the report, present the morning
summary, draft individually tailored replies inside the operator's
price/permission bounds, and stop for human approval before anything
leaves the machine. Gates that protect the account live in code, not
in a model's mood.

## Limitations, honestly

Demo data is fictional and no live inbox is connected yet. Gate
quality depends on how fresh the scope/duplicate/patch inputs are —
ClawTriage enforces the decision, it does not magically know a
duplicate nobody recorded. That is exactly why a human approves
every send.

## Credits

- OpenClaw (MIT) — agent runtime and skill format: https://openclaw.ai
- Everything else in this repository is original work written for
  this challenge, with AI assistance, as the rules allow.
