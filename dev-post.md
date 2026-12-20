<!-- PREPARED 2026-12-17: expected repo URL filled in. Verify repo + demo link are live after upload, before publishing on DEV as @mhsecurity. -->
---
title: "🦞 ClawTriage: the OpenClaw desk that gates before it scores, so one wrong bug report can't ban my account"
published: false
tags: openclawchallenge, ai, security, wordpress
---

*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

## What it does

One wrong submission can get a bug-bounty researcher's account
banned. I know, because the expensive mistakes in my WordPress
security practice are never the missed bugs. They are submitting an
out-of-scope report, chasing a duplicate someone published months
ago, or carefully answering a robot acknowledgement while a real
client waits.

**ClawTriage** is an OpenClaw skill that runs my morning security
desk. It takes plugin findings and inbox replies and turns them
into one short, honest action list: what is genuinely submit-ready,
which replies need an answer today, and what was parked or dropped
to protect the account — with the reason attached to every item.

On the fictional demo data in this repo, that means **12 items in,
4 actions out**: 1 submit-ready finding and 3 replies to answer
today, while 8 items of noise (5 parked/dropped findings, a bounce,
an auto-ack and a decline) are filed away with reasons instead of
eating my morning. Re-running it surfaces **0 new items** — it
remembers what it already processed.

## How it works

The design decision that matters: **gates before score.**

| Layer | Who does it | Why |
|---|---|---|
| Scope / duplicate / patch gates, scoring, reply classification, state | Deterministic local tool (`triage.py`, no network, no keys) | Account-protecting rules must never depend on a model's mood |
| Running the tool, reading the report, presenting the morning summary, drafting tailored replies inside my bounds | The OpenClaw agent, guided by `SKILL.md` | Judgement and drafting are where an agent earns its keep |
| Sending a reply or submitting a report | Me, always | Nothing is sent or submitted automatically |

So the highest-scored finding in the demo (an unauthenticated SQL
injection, score 78) is **dropped** because it was already patched
upstream. An admin-takeover (77) is **parked** because it falls
outside bounty-program scope. Exactly one finding survives as
submit-ready. Replies are classified as interested, price
objection, sample request, decline, auto-ack or bounce, each with
a priority and a concrete next action — deposit first, written
site-owner permission before any audit, no passwords by email,
never below the price floor without my approval.

Where OpenClaw does meaningful work: it owns the workflow end to
end — invoking the tool with its exec tool, holding the state of
what was already triaged, coordinating the morning summary, and
drafting an individually tailored reply for each real client
instead of a template. The skill installs into OpenClaw and shows
`wp-security-triage ✓ ready` in `openclaw skills list` (verified
locally on OpenClaw 2026.12.13).

## Proof, not promises

I checked the gate invariant exhaustively, not anecdotally. `eval_gates.py` in the repo runs **128 synthetic findings** (every combination of patched / duplicate / in-scope / locally-proven, across 4 vulnerability types and 2 attacker levels, all at 200k installs so scores run high):

```
eval: 128 synthetic findings, 8 submit-ready
(only in-scope+proven+no-duplicate+unpatched),
88 high-score (>=70) correctly blocked by gates,
0 gate violations
```

That is the whole point in one line: **88 findings scored 70+ and were still blocked**, because a scary score must never override a patch, a duplicate, or scope. Try it: `python3 eval_gates.py` — two seconds, no keys.

| Check | Result |
|---|---|
| Demo run 1 | 12 processed, 12 new, 1 submit-ready, 3 replies today |
| Demo run 2 | 0 new — state remembered |
| Gate eval | 128 cases, 0 violations, 88 high-score blocked |
| Network / keys / sends | none / none / none — human approves |

## Demo

▶️ [Watch the 40-second demo](https://github.com/Ahmed70001/clawtriage/blob/main/demo.mp4) (in the repo, voiceover + sound effects only, no music)

40 seconds, fictional demo data, personal story first — our shield
character goes worried → overwhelmed → determined → proud — then a
real terminal run and a before/after proof: six plugin findings and
six inbox replies. Voiceover plus sound effects only, no music,
character speaking from the side, no caption boxes. Watch the highest-scored finding get dropped as already
patched, an admin-takeover get parked as out of scope, and exactly
one finding survive as submit-ready — while three replies are
flagged for action today. A second run shows `new=0`: the desk
remembers.

## Evidence index

| Claim | Where to verify |
|---|---|
| 128 cases, 88 high-score blocked, 0 violations | `python3 eval_gates.py` in the repo |
| 12 in, 4 actions out, re-run 0 new | `python3 skills/wp-security-triage/scripts/triage.py` twice |
| Score-only 96 sent / 88 dangerous vs gates-first 8 / 0 | Ablation table below, same 128 cases |
| Nothing sent automatically | `SKILL.md` approval bounds + demo output |
| No network, no keys, write-limited policy | `python3 check_policy.py` — 7/7 checks pass |
| Incomplete-report gate + pain features | `python3 eval_pains.py` — 3/3 checks pass |
| Demo video | `demo.mp4` in repo root (40s: risk, morning, gates, real run, before/after, approve, try it) |

## Track

**Workshop Wonders.** This changes how a real one-person security
practice starts its day. The problem is complex because the cost
of a wrong call is asymmetric: one out-of-scope submission can
mean a ban, one ignored interested reply can mean a lost client,
and both hide inside the same pile of scary-looking findings and
noisy inboxes. The productivity gain is measurable on the demo
data (12 items → 4 actions, 8 filed with reasons, 0 repeats on
re-run) and the safety gain is the point: gates in code, judgement
in the agent, approval with the human.

## Setup

Repository: https://github.com/Ahmed70001/clawtriage

Try it in two minutes, no model or keys required:

```bash
python3 skills/wp-security-triage/scripts/triage.py
cat output/report.md
python3 skills/wp-security-triage/scripts/triage.py   # again: new=0
```

Or install it as an OpenClaw skill:

```bash
npm install -g openclaw@latest
openclaw onboard --install-daemon
openclaw skills install ./skills/wp-security-triage --as wp-security-triage
openclaw skills check
```

Then ask your agent to run the morning security desk. It will run
the triage tool, summarise what needs you today, and draft replies
inside the bounds in `SKILL.md` — for your approval, never sent
automatically.

Disclosure: built for this challenge with AI assistance, as the
rules allow. OpenClaw itself is MIT-licensed
(https://openclaw.ai). All demo data is fictional; no real client,
plugin vulnerability or credential appears anywhere in the project.
No paid service is required to reproduce the demo.


## Ablation: score-only vs gates-first (same 128 cases)

| Policy | Would submit | Dangerous submits |
|---|---|---|
| Score-only (submit everything 70+) | 96 | 88 patched/duplicate/out-of-scope/unproven |
| Gates-first (ClawTriage) | 8 | 0 |

Score-only is how accounts get banned. Gates-first is the product.

## Defense in depth: an OpenShell-ready policy

ClawTriage's deterministic core needs **no network and no keys**, so
the repo ships `openshell-policy.yaml`: a deny-by-default NVIDIA
OpenShell sandbox policy that grants the tool no network endpoints at
all, write access only to `/sandbox`, `/tmp` and `/dev/null`, and an
unprivileged `sandbox` user. `python3 check_policy.py` validates the
policy against the actual code — 7/7 checks pass, including proof
that `triage.py` and `eval_gates.py` import no network/subprocess
modules and reference no credentials.

Honestly: I authored and locally validated this policy against
NVIDIA's OpenShell policy schema; I did not run this demo under
OpenShell, and I am not claiming the North Pole Security award. If
you operate OpenShell, the policy is ready to apply, and anything the
agent tried to reach would be denied and audit-logged. Gates in code,
sandbox around the agent, approval with the human — three layers,
none of them a prompt asking nicely.

## Not just my problem

These pains are documented across the industry, not only in my
inbox. Programs historically reject 50–70% of submissions as
duplicates or false positives, and AI-generated report floods have
pushed maintainers to close programs and demand validated proof
before submission; ineligible or unproven reports can also hurt a
researcher's platform signal and reputation. Duplicate closures pay
only the first reporter, however good the second report was.

ClawTriage answers each one in code: scope/duplicate/patch gates
before score, a completeness gate that blocks vague or unproven
reports before they can hurt your signal, same-root-cause dedupe
inside a batch (one fix closes both — submit once), stale-reply
escalation so a real client never waits behind robot noise, and a
follow-up clock instead of resubmitting. Sources:
[Synack on triage overload](https://www.synack.com/blog/the-bug-bounty-model-is-failing-its-time-to-say-it-out-loud/),
[Intigriti on duplicate costs](https://www.intigriti.com/blog/business-insights/preventing-the-growing-costs-of-repeat-and-duplicate-bug-bounty-submissions).

## Limitations, honestly

Demo data is fictional and no live inbox is connected yet. Gate
quality depends on how fresh the scope/duplicate/patch inputs are —
ClawTriage enforces the decision, it does not magically know a
duplicate nobody recorded. That is exactly why a human approves
every send.

**Which gate would you run first: scope, duplicate, or already-patched?**

## New gates: checkable claims, quarantined injections
Real programs closed under AI-slop floods, so ClawTriage now verifies the
claim itself: cited file/function must exist, reproducer must replay,
tested version must match. Findings or replies that try to instruct the
agent past the gates are quarantined — untrusted text is data, never
instructions, including unicode, leetspeak and Arabic evasions. A
scope-asset gate parks redirect-to-out-of-scope findings before scoring.
Every run writes a local dashboard and a SHA-256 audit manifest.
`python3 eval_big.py`: 256 combinations, exactly 1 submit-ready,
0 violations, injection 4/4 quarantined. `python3 eval_edge.py`: 8/8.

## OpenShell integration (stronger project, honestly labelled)

ClawTriage now ships `run_openshell.py` and `OPENSHELL.md` alongside
the deny-by-default policy: if OpenShell is installed it runs under
the policy; otherwise a local simulation applies the same restrictions
(credentials scrubbed, network blocked, writes confined, audit log)
and says so. `eval_openshell.py` passes 9/9. This is defense in depth
to make the project stronger — not a North Pole Security award entry,
and no OpenShell execution is claimed for this demo.
