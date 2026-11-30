# Clodfa shield — red team report (1 Dec 2026)

Branch `shield-redteam`, commit `6955627`. Offline simulations only (fake clock, `Shield::decide`), nothing sent on a network.
Files: `rust/clodfa-shield/tests/redteam_{trust,botnet,pow}.rs` (+ `redteam_common/`), `tests/test_redteam.py`.
Weakness tests assert the property the shield *should* have, fail today, and are `#[ignore]`d (Python: skipped unless `REDTEAM=1`). Default suites stay green (Rust 29 passed / 13 ignored, Python 56 OK, clippy + fmt clean). Reproduce: `cd rust && cargo test --release --no-fail-fast -- --ignored --nocapture`. Release-build numbers, default config (puzzle difficulty 4 in simulations, 16 where its cost is measured).

## Findings

| # | Severity | Finding | Test | Measured |
|---|---|---|---|---|
| 1 | Critical | Breaker baseline can be ramped: trusted traffic kept just under 5x raises the baseline ~19%/min | `breaker_baseline_cannot_be_ramped_by_trusted_traffic` | 50 farmed keys: fast lane 100/min -> 116,857/min (1168x) in 32 min, 0 trips, 0 requests lost. At 2x: 142 min; at 1.3x: 478 min |
| 2 | Critical | Shared addresses are banned: limits and bans are per address; a valid pass changes nothing | `users_behind_one_shared_address_are_not_banned` (also Python) | 25-request page every ~45 s per user: 5 users fine; 10 users banned after 227 s, 93.8% blocked in 1 h; 100 users banned after 21 s, 99.9% blocked |
| 3 | Critical | No limit above the /64 (known, §21.2-2) | `one_ipv6_48_is_bounded_in_aggregate` | 4096 /64s: 204,800 of 204,800 passed (40,960 req/s). Full /48: 655,360 req/s |
| 4 | High | The puzzle is optional: `is_browser=false` gets `Scrub` at the same rate, zero hashes | `skipping_the_puzzle_costs_something` (also Python) | 600 vs 600 requests passed in 60 s |
| 5 | High | Puzzle is nearly free for those who do solve: one solve = 24 h pass for the whole address group | `puzzle_is_a_real_cost_for_a_botnet` | Naive solver, 6.1 M hashes/s: 11 ms per puzzle, 0.076 hash per allowed request, a whole /48 armed in 702 s on one core |
| 6 | High | Trust is earned in 3 days, not 7 (daily cap resets at midnight). Python needs 7 | `trust_takes_about_a_week_to_earn` | Fast lane after 72.00 h, 25 requests, 5 puzzles |
| 7 | High | Open breaker removes only `Direct`; farmed keys keep the 4x rate limit and need no cookie | `open_breaker_puts_everyone_back_to_normal_limits` | 2400 of 2400 passed in 60 s with breaker open (normal client: 640) |
| 8 | High | Breaker cold start: baseline seeded at 0, trips at request 201, then can never close on a busy site. Bites once T2 persists trust without the baseline | `breaker_recovers_after_cold_start_on_busy_site` | Steady 1000/min: open 1440 of 1440 minutes |
| 9 | High | Solving flood evicts earned trust and live bans (one shared LRU) | `solving_flood_cannot_evict_trust_or_bans` (also Python) | cap+1 solves wipe both; default cap = 500,001 solves, ~3.3e10 hashes (~90 core-minutes), needs 8 /48s |
| 10 | Medium | Token expiry uses process uptime (Python uses wall clock); breaks once the secret is shared (T2) | `pass_expiry_is_wall_clock_not_uptime` | 24 h pass still valid 10 days after a restart; a fresh worker's pass refused by a 30-day-old worker |
| 11 | Medium | A pass issued before a ban works again when the ban ends | `ban_invalidates_passes_issued_before_it` | `Scrub (valid pass)` 1 s after a 1 h ban |
| 12 | Medium | Ban evasion: 2 strikes per 600 s window never ban | `repeated_bursts_eventually_ban` | 24 h pulsed flood, 2.85 M requests: never banned (34,034 passed; the rate limit itself holds) |
| 13 | Low | Port/reference drift: Python accepts IPv6 zone ids, Rust rejects; Python has no breaker or score. First-contact challenge is the costliest path | `test_zone_id_is_rejected_like_in_rust`, `measure_decide_cost_per_path` | challenge 3838 ns, scrub 420 ns, banned 40 ns |

## Suggested fixes (all defensive; no rule in HANDOFF §4 is bent)

1. **Baseline (1, 8)**: learn from a slow reference (median of the same hour over past days, per §22.3), cap baseline growth per day (e.g. +20%). Seed from the first *full* window, and persist the baseline with trust. Let "calm" also mean "stable for N windows".
2. **Open breaker (7)**: compute the rate multiplier after the breaker check; open = multiplier 1 for everyone.
3. **Shared addresses (2)**: when an address shows many distinct valid passes, give each pass its own small bucket inside a capped per-address table. Over-limit there means "challenge again / slow down"; ban pass-less requests first. Decay the ban counter.
4. **Hierarchy (3, 9)**: T3 counters at /56, /48 plus a global budget for new clients under load; the same budget should limit *trust-record creation* per /48. Keep bans in their own table; evict lowest score first, not least recent.
5. **Puzzle (4, 5)**: unverified non-browser clients get a lower rate class and a shared budget under load. Raise difficulty under load, shorten the pass, and count use per pass.
6. **Trust speed (6)**: fast lane requires score >= high *and* 7 days since first reward; rolling 24 h gain cap.
7. **Tokens (10, 11)**: wall-clock seconds for expiry; include the key's ban count in the pass signature.
8. **Strikes (12)**: sliding window with decay instead of a window that resets.

## What the design gets right

- **Banned and unknown traffic is cheap and leaves no trace**: 20,000 unsolved first contacts add zero trust records and cannot evict a ban (`holds_unsolved_flood_costs_no_trust_memory_and_keeps_bans`); a banned request costs 40 ns.
- **A single flooding source is contained**: 1000 req/s for 60 s passes at most burst + rate and is banned within ~20 s (`holds_single_source_flood_is_capped_then_banned`).
- **Tokens are sound**: passes are bound to the address group, tampering and replays are rejected (`holds_pass_is_bound_to_its_address_group`), and a *sudden* strike by farmed keys does trip the breaker (`holds_sudden_strike_by_farmed_keys_trips_breaker`).

## Notes

Finding 2 depends on the page model (25 requests per page load); lighter pages raise the threshold, they do not remove it. GPU solve rates were not measured. No shield code was changed; fixes 2, 7 and 8 are small, the rest overlap with T2/T3/T4.
