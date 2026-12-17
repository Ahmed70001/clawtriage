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

## Demo

▶️ [Watch the 61-second demo](https://github.com/Ahmed70001/clawtriage/blob/main/demo.mp4) (in the repo, sound effects only, no music)

61 seconds, fictional demo data: six plugin findings and six inbox
replies. Watch the highest-scored finding get dropped as already
patched, an admin-takeover get parked as out of scope, and exactly
one finding survive as submit-ready — while three replies are
flagged for action today. A second run shows `new=0`: the desk
remembers.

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
