# ClawTriage — a WordPress security desk in OpenClaw

An OpenClaw skill that turns a messy pile of WordPress plugin security
findings and client inbox replies into one short, honest morning
action list — and, just as importantly, stops you from wasting effort
or risking a bounty-program submission ban on out-of-scope or
duplicate reports.

Built for the OpenClaw Challenge: Round 2 (Workshop Wonders track).
All demo data in `examples/` is fictional.

## What it does

- Scores plugin findings by vulnerability type, required privilege,
  install count and local proof.
- Applies scope/duplicate/patch gates **before** score: out-of-scope
  types are parked, duplicates and already-patched findings are
  dropped, unproven findings are sent back for a local PoC. A scary
  admin-takeover that is outside program scope never becomes a
  submission.
- Classifies client replies (interested, price objection, sample
  request, decline, auto-acknowledgement, bounce) with a priority
  and a concrete next action for each.
- Remembers processed items in `output/state.json`, so re-runs only
  surface what is new.
- Writes `output/report.md` (human summary) and `output/tasks.json`
  (machine-readable queue).
- Sends nothing and submits nothing. The OpenClaw agent drafts;
  the human approves every reply and every report.

## How OpenClaw fits

The skill in `skills/wp-security-triage/SKILL.md` teaches the agent
the daily workflow: run the triage tool with its exec tool, read the
report, present the morning summary, draft individually tailored
replies inside the operator's price/permission bounds, and stop for
human approval before anything leaves the machine. The deterministic
Python tool does the scoring and state-keeping; the agent does the
judgement, drafting and coordination. That split is deliberate:
gates that protect the account must never depend on a model's mood.

## Run it

```bash
# 1. Install OpenClaw (Node 24 recommended)
npm install -g openclaw@latest
openclaw onboard --install-daemon

# 2. Install this skill into your workspace
openclaw skills install ./skills/wp-security-triage --as wp-security-triage
openclaw skills check

# 3. Or run the triage tool directly, no model or keys needed
python3 skills/wp-security-triage/scripts/triage.py
cat output/report.md
```

No API keys, paid services or network access are required for the
demo: the tool is local and deterministic, and the example data is
fictional. In production you would point `--plugins` and `--replies`
at your own exports and let your OpenClaw agent (with whichever model
you already use) run the workflow on a schedule.

## Why I built it

I run a small WordPress security practice. The expensive mistakes in
this work are not missed bugs; they are submitting an out-of-scope
report and earning a ban, chasing a duplicate someone published
months ago, or answering a robot acknowledgement while a real client
waits. ClawTriage encodes those lessons as gates, then lets the agent
do the part it is good at: reading context and drafting the reply a
human actually wants to send.

## Credits

- OpenClaw (MIT) — agent runtime and skill format:
  https://openclaw.ai / https://docs.openclaw.ai
- Everything else in this repository is original work written for
  this challenge, with AI assistance, as the rules allow.
