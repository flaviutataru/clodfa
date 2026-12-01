# Proxy view, debate round 3

**The knob should be a share of the link.** I made `challenge_bandwidth_mbit` easy to misread: anyone sets it to "my link", and then challenges alone can fill it, which is exactly what broke H1. Proposal, a config-only change:
- `link_mbit` (what the operator knows) plus `challenge_link_share`, default **0.2**.
- Reserve = `link_mbit × share × 1e6 ÷ 8 ÷ challenge_wire_bytes()`. At 100 Mbit and 976 B, that is about 2,560 challenges/s.
- Keep `challenge_bandwidth_mbit` as an override.
- Plain-language error if the share is above 0.5. At 0.5 the sweep already reached 78% of the link once Shed's own 503s are counted.

The 20% must cover the *extra* bytes only. Shed's tiny 503s already take 37% of the link in polite floods, so the budget question is "challenge bytes on top of that".

**Auto's 130 s delay:** acceptable as a default, not as the only option. Real newcomers lose about two minutes per flood; Auto was 0.7 points behind Tiered-sized. I'd keep 120 s for engaging (it avoids flapping on spikes) and document `under_attack: on` for operators who know they are targeted. A faster engage on very high pressure needs its own run.

**Round-4 holes the proxy touches:**
- **Solve cap and pass-only lockout (1, 2, 4)** are real lockouts of innocent people behind a NAT, and the attacker can renew them.
  - The proxy can feed a better signal: it already sends `conn_id`. Count solves per *connection*: a device solving 60 puzzles on a few connections differs from 300 people on 300 connections.
  - Pass-only mode should keep issuing challenges from a small per-address budget, so newcomers get a pass instead of a wall.
  - Until fixed, both should ship log-only.
- **Patient minting (3)** is shield-side.

**Pre-registered default for the next run:** **Tiered with `challenge_link_share` = 0.2** as the challenger, Auto at the same share as a second candidate, Shed as the baseline. Same H1–H3 rule, with H1 measured on total shield bytes.

If Tiered at 20% clears both the 3 points and H1, it becomes the default. Otherwise Shed stays, with Auto at 20% recommended in the docs for sites that care about newcomers.
