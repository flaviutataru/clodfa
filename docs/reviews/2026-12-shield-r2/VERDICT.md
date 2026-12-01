# Shield review, round 2 (December 2026) — verdict

**Question:** when the new-client budget is empty during a flood, what do brand-new browsers get? The owner chose to build both answers as a config option (`flood_mode: shed | tiered`) and to pick the default from measured results, not opinions.

**Method:** the red team wrote the benchmark and a scoring rule *before* any Tiered code existed and committed the rule first (`FLOOD_BENCH_RULE.md`): eight offline, seeded scenarios, identical traffic for both modes, weighted score, Tiered becomes the default only if it wins by ≥ 3 points without letting more bots through; a tie keeps Shed. Reports in this folder: `bench.md`, `modes.md`, `wiring.md`, `results.md` (+ `bench_run.txt`), and the debate: `modes-debate.md`, `proxy-debate.md`, `edge-debate.md`.

## Result

| Mode | Score (8 scenarios) |
|---|---|
| Shed (default) | **91.72** |
| Tiered (reserve 50/s) | 91.65 |
| No budget (control: challenge every browser) | 96.24 |

**Shed stays the default** (tie under the pre-registered rule). Tiered gained nothing because bots claiming to be browsers (about 12,000 req/s) took the whole 50/s reserve; newcomers admitted were identical in both modes (59.5% in the polite-bot scenarios).

## What the debate agreed (all four)

1. **The "third mode" is Tiered with a properly sized reserve**, not new code. The control's higher score comes from challenging every browser; the proxy measured that CPU is not the limit (≈ 16,400 challenges/s ≈ 6% of a core), **bandwidth is**: ≈ 450 Mbit/s with today's 3.4 KB challenge page. → Serve the solver as a cacheable `solver.js` (page ≈ 1 KB), add a `challenge_bandwidth_mbit` setting that sizes the reserve, add a bytes-out metric to the benchmark, then re-run with a reserve sweep (50 / 2,000 / 20,000 / unbounded) before changing any default.
2. **Optional "under attack" switch** (edge): Shed as the quiet zero-config default; a stronger always-challenge posture that operators switch on (or that auto-engages under sustained shedding), as real systems do. Document that visitors without JavaScript are not served during an attack.
3. **Three regressions from the shared-address fix (R4) are real** and must be fixed before any public deployment:
   - minting many passes on one address multiplied its rate (8 passes → 80 req/s instead of 10);
   - traffic carrying a valid pass was never banned;
   - showing 3 passes made an address ban-immune even for pass-less floods.
   → Strike and revoke the *pass* (bounded revoked list; the proxy clears the cookie and re-challenges); the shared-address allowance grows only as distinct passes appear on distinct connections over days; cap puzzle solves per address; replace ban immunity with a "pass-only" mode (the address's pass-less traffic is blocked, pass holders keep working).
4. **Restore the /48 defaults** (400/s, burst 1600). Lowering them made a test pass but blocked 55% of 300 real users in one /48. Give valid-pass traffic its own group bucket instead.
5. **Breaker baseline needs an absolute ceiling**: the +20%/day cap compounds (≈ 285× in 30 days). Anchor to about 2× the low baseline of the last 30 days (persisted), plus an operator `max_trusted_rps`; restore a 30-day ramp assertion in the test.
6. **Mint challenge tokens outside the shield lock**: two threads on one lock ran 4× slower per operation.
7. Expose `log_only` in the proxy YAML; ship new budgets log-only first.

## Status after this round (merged)

Both flood modes, `log_only`, wall-clock token expiry, trust-never-bypasses-limits, breaker growth cap, lower class for unverified non-browsers, 7-day trust timing, crawler verification before the challenge, persistent secret and state, graceful shutdown, connection guard and minimum data rate are merged. Red-team findings: 6 closed, 1 mostly, 2 partly, 4 open; the 3 regressions above are recorded as ignored tests in `redteam_round3.rs` and become regression guards once fixed.

**Not production-ready** until items 3–5 are fixed.
