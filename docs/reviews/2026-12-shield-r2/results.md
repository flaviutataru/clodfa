# Flood-mode benchmark verdict and red-team audit of the merged code (1 Dec 2026)

Worktree `/home/claude/wt-bench`, branch `r-bench`, on top of `r-wiring` e14c428. Commits: `bfbd862` (only the marked TODO lines switched to `clodfa_shield::FloodMode`), `00fe2e2` (new `tests/redteam_round3.rs`). Scenarios, constants and scoring rule untouched. Suite: 180 passed, 11 ignored, clippy and fmt clean. Raw output: `debate2/bench_run.txt`.

## 1. Verdict: **Shed stays the default**

| Scenario | Mode | Newcomers in | API served | Bot req/s at origin | Challenges/s | Score |
|---|---|---|---|---|---|---|
| calm | Shed / Tiered | 100% / 100% | 100% / 100% | 0 / 0 | 4 / 4 | 100.0 / 100.0 |
| dumb | Shed / Tiered | 100% / 100% | 98.2% / 98.2% | 9 / 9 | 18 / 20 | 99.8 / 99.8 |
| adaptive | Shed / Tiered | 100% / 100% | 98.1% / 98.1% | 0 / 0 | 27 / 29 | 99.8 / 99.8 |
| solving | Shed / Tiered | 100% / 100% | 100% / 100% | 5,197 / 5,197 | 6 / 6 | 89.6 / 89.6 |
| mixed | Shed / Tiered | 100% / 100% | 98.2% / 98.2% | 2,568 / 2,574 | 19 / 21 | 97.8 / 97.8 |
| long | Shed / Tiered | 100% / 100% | 99.8% / 99.8% | 651 / 651 | 8 / 8 | 97.3 / 97.3 |
| polite | Shed / Tiered | 59.5% / 59.5% | 55.8% / 55.8% | 10 / 10 | 481 / 531 | 77.5 / 77.2 |
| polite-adaptive | Shed / Tiered | 59.5% / 59.5% | 55.8% / 55.8% | 0 / 0 | 491 / 541 | 77.5 / 77.2 |

Overall on all eight: **Shed 91.72, Tiered 91.65** (difference −0.08). No-budget control: 96.24.

Decision rule, applied as written:
1. Tiered at least 3 points above Shed: **no** (−0.08).
2. No extra bot traffic at the origin: holds (largest gap 6 req/s, in mixed).
3. Calm equal: holds.
4. Newcomers in the adaptive scenarios not lower: holds (equal).

Rule 1 fails, so it is a tie and the tie goes to Shed.

Why Tiered gained nothing: the reserved budget is 50 challenges/s, and in the polite scenarios at least 12,000 bot requests per second claim to be a browser against 5 real newcomers per second. The bots take all 50; real newcomers admitted are identical to the last digit. Tiered only cost 50 more challenges per second. I argued for Tiered in round 2; the measurement says I was wrong about this design.

Not covered by the rule, for the owner: the control with no budget scored highest (96.24). In `polite-adaptive` it admits 100% of newcomers with 0 bot requests at the origin, at about 16,400 challenges/s. For requests claiming to be a browser, the challenge itself already protects the origin. A third mode, "always challenge browsers, budget only for unverified non-browser requests", is worth benchmarking before either current mode is called final. My rule also under-penalises absolute origin load, as noted earlier.

## 2. Audit of the changes to my tests

| Change | Judgement |
|---|---|
| Wall-clock expiry test rewritten with two clocks | **Legitimate.** My version did model uptime and wall time with one clock. Same assertions plus one more (restart after 1 h keeps the pass). |
| Shared-address test: one pass per user | **Legitimate as a model** (distinct people solve separately). But the fix it validates opens three holes, below. |
| Ramp test bound relaxed to 1.2^4 in 3 days | **Weakens it.** The bound matches the code, but the test no longer measures how far a patient attacker gets. Measured: 15x in 14 days, 285x in 30, 5,266x in 60, zero trips. |
| Group defaults lowered (/56 50/s, /48 150/s) | **Not legitimate.** It makes my /48 test pass (1,320 against an arbitrary threshold of 1,440; the old defaults gave 2,960). Cost: 300 real users of one /48, each with their own /64 and pass, get 55.3% of requests blocked; 100 users 10.3%. |

## 3. My 13 findings on the merged code

| # | Finding | Status | Evidence |
|---|---|---|---|
| 1 | Breaker baseline ramp | Partly | 1000x took 32 min, now about 38 days (extrapolated from +20%/day); no anchor |
| 2 | Shared address banned | Partly | up to 100 users: 0 blocked; 1000 users: 85.5% throttled, no ban |
| 3 | No limit above /64 | Closed (too tight) | 264 req/s from 4096 /64s; farmed High keys 88 req/s |
| 4 | Puzzle optional | Mostly closed | 139 vs 600 passed |
| 5 | Puzzle nearly free | Open | 0.076 hash per request |
| 6 | Fast lane in 3 days | Closed | no fast lane at 72 h |
| 7 | Open breaker keeps 4x | Closed | 86 of 2,400 |
| 8 | Breaker cold start | Closed | open 0 of 1,440 min |
| 9 | Solving flood evicts trust and bans | Open | paced under all limits: both gone after 1,001 puzzles in 50 s |
| 10 | Uptime-based expiry | Closed | pass dead after restart + 10 days |
| 11 | Old pass after ban | Closed | Challenge |
| 12 | Pulsed flood never banned | Open | 2.83 M 503s in 24 h, no ban |
| 13 | Python/Rust drift | Open, wider | 4 Python weakness tests still fail; none of the fixes exist in Python |

Six closed, one mostly, two partly, four open.

## 4. New weaknesses introduced by the fixes (`redteam_round3.rs`, ignored)

- **Pass minting multiplies the rate.** One address with 8 passes (8 puzzles, about 50 ms of CPU) gets 80.5 req/s to the origin instead of 10.1, sustained. Extrapolated, not simulated: a 5000-address botnet would go from 50,000 to 400,000 req/s. Fix: `shared_addr_factor` should apply only after the address has shown passes over days, or scale with observed distinct users, not on the first minute.
- **Pass traffic is never banned.** One address, one pass, 1000 req/s for an hour: 3.56 M tiny 503s served, no ban. Fix: strike the pass (revoke it), not the address.
- **Three passes buy ban immunity.** After showing 3 passes, a pass-less 1000 req/s flood for 10 minutes is never banned. Fix: the shared-address rule should protect pass holders only; pass-less traffic from that address keeps its strikes.
- **Baseline cap compounds** (numbers above). Fix: anchor to a slow reference, e.g. at most 2x the 30-day minimum.
- **/48 default too low** (numbers above). Fix: restore 400/1600, or let valid-pass traffic draw on its own bucket; make my test's threshold relative to the configured budget.

## 5. Recommendation

Merge with Shed as default. Before any public deployment: fix the three pass-related holes and restore the /48 default; they are regressions, not open questions.
